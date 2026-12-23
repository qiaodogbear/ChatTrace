"""M2 DecryptService: turn a validated 32-byte WeChat 4.x master key into plaintext
SQLite copies under the per-account working tree.

Each encrypted DB derives its own page key from its own file-header salt:
    enc_key = PBKDF2-HMAC-SHA512(master_key, salt=head[0:16], 256000 iters, 32 bytes)
Every 4096-byte page is CBC-encrypted: AES(key, iv=page[-80-16 : -80]) over page[0:-80],
with the leading 16 magic bytes and trailing 80-byte reserve written through verbatim.

Output mirrors the source layout so query layers treat it like a normal db_storage tree:
    <account>/decrypted/<subdir>/<name>.db   (subdir ∈ contact|session|message|…)

Hardening (local fork of ChatTrace 0.5.1):
- decrypt to a temp file, validate it with SQLite ``PRAGMA quick_check`` (+ schema and
  ``Msg_*`` presence for message shards), and only then ``os.replace`` onto the final
  path; a failed validation never leaves a bad output behind;
- a sidecar manifest ``<name>.db.meta.json`` stores the key fingerprint and the source's
  size + mtime_ns (captured BEFORE decrypting, re-checked before publishing);
  incremental freshness is judged from that manifest, not raw mtimes;
- non-empty ``-wal`` side files are reported as ``wal_pending`` (never merged).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import sqlite3
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from Cryptodome.Cipher import AES

from .. import __version__
from ..config import sqlite_ro_uri

PAGE = 4096
RESERVE = 80
SQLITE_MAGIC = b"SQLite format 3\x00"
PBKDF2_ITERATIONS = 256000
MANIFEST_SCHEMA = 1
MANIFEST_SUFFIX = ".meta.json"
_KEY_FP_LABEL = b"chattrace-key-fp-v1"

ProgressCallback = Callable[[str, str, str], None]  # (phase, db_name, detail)

_ROLE_RANK = {"contact": 0, "session": 1, "message": 2, "message_resource": 3}
_NUM_RE = re.compile(r"(\d+)")


class DecryptError(RuntimeError):
    pass


def _numeric_key(name: str) -> tuple:
    def convert(part: str) -> tuple:
        return (int(part), "") if part.isdigit() else (10**9, part)

    return tuple(convert(part) for part in _NUM_RE.split(name))


def _sort_key(db_path: Path) -> tuple:
    role = db_path.parent.name
    rank = _ROLE_RANK.get(role, 9)
    return (rank, _numeric_key(db_path.name))


def discover_source_dbs(db_storage: Path) -> list[Path]:
    """All WeChat 4.x DBs under db_storage (recursive, role-prioritised)."""
    if not db_storage.is_dir():
        raise DecryptError(f"db_storage not found: {db_storage}")
    found = [p for p in db_storage.rglob("*.db") if p.is_file()]
    if not found:
        raise DecryptError(f"no .db files under {db_storage}")
    found = [p for p in found if not p.name.endswith(".tmp")]
    return sorted(found, key=_sort_key)


def enc_key_for(db_path: Path, master_key: bytes) -> bytes:
    with open(db_path, "rb") as fp:
        salt = fp.read(16)
    if len(salt) != 16:
        raise DecryptError(f"cannot read header salt from {db_path}")
    return hashlib.pbkdf2_hmac("sha512", master_key, salt, PBKDF2_ITERATIONS, dklen=32)


def _decrypt_page(page: bytes, key: bytes) -> bytes:
    iv = page[-RESERVE : -RESERVE + 16]
    return AES.new(key, AES.MODE_CBC, iv).decrypt(page[:-RESERVE])


def key_fingerprint(master_key: bytes) -> str:
    """Stable, non-reversible tag for a master key (never stores the key itself)."""
    return hmac.new(_KEY_FP_LABEL, bytes(master_key), hashlib.sha256).hexdigest()[:16]


def manifest_path_for(dst: Path) -> Path:
    return dst.with_name(dst.name + MANIFEST_SUFFIX)


def _source_stamp(src: Path) -> tuple[int, int]:
    st = src.stat()
    return int(st.st_size), int(st.st_mtime_ns)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _manifest_payload(master_key: bytes, stamp: tuple[int, int]) -> dict:
    size, mtime_ns = stamp
    return {
        "schema": MANIFEST_SCHEMA,
        "key_fp": key_fingerprint(master_key),
        "source_size": size,
        "source_mtime_ns": mtime_ns,
        "decryptor_version": __version__,
        "verified": True,
    }


def _write_json_tmp(target_dir: Path, prefix: str, payload: dict) -> Path:
    """Write JSON to a temp file in target_dir; return its path (never raises after leak)."""
    fd, tmp = tempfile.mkstemp(dir=str(target_dir), prefix=prefix, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return Path(tmp)


def _read_manifest(dst: Path) -> dict | None:
    try:
        payload = json.loads(manifest_path_for(dst).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return payload if isinstance(payload, dict) else None


def decrypt_file(src: Path, dst: Path, master_key: bytes) -> None:
    """Stream-decrypt src into tmp, validate it, then atomically replace dst.

    The source stamp is captured BEFORE reading; if the source changes while decrypting
    or validating, the tmp file is discarded and DecryptError is raised. The manifest is
    prepared before the final replace, so a manifest-write failure cannot leave a
    published output whose manifest is stale/missing because of a later write error.
    On any failure the pre-existing dst is left untouched.
    """
    stamp_before = _source_stamp(src)
    key = enc_key_for(src, master_key)
    dst.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(dir=str(dst.parent), prefix=".dec-", suffix=".tmp")
    tmp = Path(tmp_path)
    manifest_tmp: Path | None = None
    try:
        with os.fdopen(fd, "wb") as f_out, open(src, "rb") as f_in:
            header = f_in.read(PAGE)
            if len(header) < PAGE:
                raise DecryptError(f"source too small to be a SQLCipher page: {src}")
            f_out.write(SQLITE_MAGIC)
            f_out.write(_decrypt_page(header[16:], key))
            f_out.write(header[-RESERVE:])
            while True:
                page = f_in.read(PAGE)
                if not page:
                    break
                if len(page) != PAGE:
                    raise DecryptError(f"truncated page in {src}")
                f_out.write(_decrypt_page(page, key))
                f_out.write(page[-RESERVE:])
        if _source_stamp(src) != stamp_before:
            raise DecryptError(f"source changed while decrypting: {src.name}")
        # Validate BEFORE publishing: bad-key output must never replace a good dst.
        smoke_test(tmp)
        if _source_stamp(src) != stamp_before:
            raise DecryptError(f"source changed while validating: {src.name}")
        tmp_st = tmp.stat()
        payload = _manifest_payload(master_key, stamp_before)
        payload["dst_sha256"] = _sha256_file(tmp)
        payload["dst_size"] = int(tmp_st.st_size)
        payload["dst_mtime_ns"] = int(tmp_st.st_mtime_ns)
        manifest_tmp = _write_json_tmp(dst.parent, ".meta-", payload)
        os.replace(tmp_path, dst)
        try:
            os.replace(manifest_tmp, manifest_path_for(dst))
        except BaseException:
            # Publish of manifest failed after dst was replaced: drop any old manifest so
            # the new dst can never be mis-classified as fresh.
            try:
                manifest_path_for(dst).unlink()
            except OSError:
                pass
            raise
        manifest_tmp = None
        # Some filesystems may not preserve the temp file's mtime across os.replace;
        # if dst's actual stamp differs from what the manifest recorded, republish the
        # manifest with the real values (a failure here only means the next status will
        # classify the output as stale and re-decrypt — never a false "fresh").
        try:
            dst_st = dst.stat()
            if int(dst_st.st_mtime_ns) != payload["dst_mtime_ns"] or int(dst_st.st_size) != payload["dst_size"]:
                payload["dst_mtime_ns"] = int(dst_st.st_mtime_ns)
                payload["dst_size"] = int(dst_st.st_size)
                manifest_tmp = _write_json_tmp(dst.parent, ".meta-", payload)
                os.replace(manifest_tmp, manifest_path_for(dst))
                manifest_tmp = None
        except OSError:
            if manifest_tmp is not None:
                try:
                    os.unlink(manifest_tmp)
                except OSError:
                    pass
    except BaseException:
        for leftover in (tmp_path, manifest_tmp):
            if leftover is None:
                continue
            try:
                os.unlink(leftover)
            except OSError:
                pass
        raise


def smoke_test(db_path: Path) -> int:
    """Validate a decrypted SQLite DB and return its sqlite_master object count.

    Raises DecryptError when PRAGMA quick_check is not ``ok``, the schema is empty, or a
    message-directory DB has no ``Msg_*`` table (typical of wrong-key plaintext). Any
    exception from sqlite3 (including UnicodeDecodeError on corrupted error text) is
    wrapped as DecryptError so one bad DB never aborts the whole decrypt batch.
    """
    try:
        con = sqlite3.connect(sqlite_ro_uri(db_path), uri=True)
        con.text_factory = lambda b: b.decode("utf-8", "replace")
    except Exception as exc:
        raise DecryptError(f"decrypted DB failed smoke test: {db_path.name}: {exc}") from exc
    try:
        check = con.execute("PRAGMA quick_check").fetchone()
        if not check or str(check[0]).strip().lower() != "ok":
            raise DecryptError(f"decrypted DB failed quick_check: {db_path.name}: {check[0] if check else 'no result'}")
        row = con.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()
        count = int(row[0]) if row else 0
        if count <= 0:
            raise DecryptError(f"decrypted DB has an empty schema: {db_path.name}")
        if db_path.parent.name.lower() == "message":
            has_msg = con.execute(
                "SELECT 1 FROM sqlite_master WHERE type IN ('table','view') AND name LIKE 'Msg_%' LIMIT 1"
            ).fetchone()
            if not has_msg:
                raise DecryptError(f"message DB has no Msg_* table: {db_path.name}")
        return count
    except DecryptError:
        raise
    except Exception as exc:  # sqlite3.Error, UnicodeDecodeError, ValueError, ...
        raise DecryptError(f"decrypted DB failed smoke test: {db_path.name}: {exc}") from exc
    finally:
        try:
            con.close()
        except Exception:
            pass


@dataclass(frozen=True)
class DecryptPlanItem:
    src: Path
    dst: Path
    stale: bool          # True when dst is missing/invalid or no longer matches source+key
    size: int


@dataclass
class DecryptReport:
    account_id: str
    discovered: int = 0
    decrypted: int = 0
    skipped: int = 0
    failed: list[tuple[str, str]] = field(default_factory=list)
    out_root: Path | None = None

    @property
    def ok(self) -> bool:
        return not self.failed and self.discovered > 0


def plan_decrypt(
    src_dbs: list[Path],
    db_storage_root: Path,
    out_db_storage: Path,
    key_fp: str | None = None,
) -> list[DecryptPlanItem]:
    items: list[DecryptPlanItem] = []
    root = Path(db_storage_root)
    for src in src_dbs:
        dst = out_db_storage / src.relative_to(root)
        try:
            size, mtime_ns = _source_stamp(src)
        except OSError:
            items.append(DecryptPlanItem(src=src, dst=dst, stale=True, size=0))
            continue
        stale = True
        try:
            if dst.exists():
                dst_stat = dst.stat()
                man = _read_manifest(dst)
                if (
                    dst_stat.st_size == size
                    and man is not None
                    and man.get("schema") == MANIFEST_SCHEMA
                    and man.get("verified") is True
                    and man.get("source_size") == size
                    and man.get("source_mtime_ns") == mtime_ns
                    and man.get("dst_size") == int(dst_stat.st_size)
                    and man.get("dst_mtime_ns") == int(dst_stat.st_mtime_ns)
                    and isinstance(man.get("dst_sha256"), str) and len(man["dst_sha256"]) == 64
                    and man.get("decryptor_version") == __version__
                    and (key_fp is None or man.get("key_fp") == key_fp)
                ):
                    stale = False
        except OSError:
            stale = True
        items.append(DecryptPlanItem(src=src, dst=dst, stale=stale, size=size))
    return items


def _db_storage_root_of(db_path: Path) -> Path:
    """Locate the db_storage ancestor of an arbitrary discovered DB path."""
    for parent in db_path.parents:
        if parent.name == "db_storage":
            return parent
    return db_path.parent.parent  # fallback: keep two levels under caller root


def wal_pending(sources: list[Path]) -> list[str]:
    """Names of source DBs with a non-empty ``-wal`` beside them (not merged)."""
    out: list[str] = []
    for src in sources:
        wal = src.with_name(src.name + "-wal")
        try:
            if wal.is_file() and wal.stat().st_size > 0:
                out.append(src.name)
        except OSError:
            pass
    return out


class DecryptService:
    """High-level orchestrator bound to one account + master key."""

    def __init__(self, db_storage: Path, master_key: bytes, out_db_storage: Path) -> None:
        self.db_storage = Path(db_storage)
        self.master_key = bytes(master_key)
        self.out_db_storage = Path(out_db_storage)

    def source_dbs(self) -> list[Path]:
        return discover_source_dbs(self.db_storage)

    def _key_fp(self) -> str | None:
        return key_fingerprint(self.master_key) if self.master_key else None

    def status(self) -> dict:
        """Per-DB readiness snapshot for UI (no key required).

        Without a key only manifest-verified outputs whose source stamp still matches are
        reported ready; key_fp is compared whenever the service was given a master key.
        """
        rows: list[dict] = []
        try:
            sources = self.source_dbs()
        except DecryptError:
            return {"dbs": [], "ready": 0, "total": 0, "error": "db_storage missing", "wal_pending": []}
        ready = 0
        for item in plan_decrypt(sources, self.db_storage, self.out_db_storage, key_fp=self._key_fp()):
            rows.append(
                {
                    "name": str(item.src.relative_to(self.db_storage)).replace("\\", "/"),
                    "size": item.size,
                    "ready": not item.stale,
                }
            )
            ready += 0 if item.stale else 1
        return {"dbs": rows, "ready": ready, "total": len(rows), "wal_pending": wal_pending(sources)}

    def run(
        self,
        progress: ProgressCallback | None = None,
        incremental: bool = True,
        verify_key: bool = True,
    ) -> DecryptReport:
        sources = self.source_dbs()
        if verify_key:
            account_db = self.db_storage / "message" / "message_0.db"
            if account_db.is_file():
                from ..keyagent.verify import test_key_against_db

                ok, detail = test_key_against_db(self.master_key, account_db)
                if not ok:
                    raise DecryptError(f"master key does not validate against {account_db.name}: {detail}")
        out_root = self.out_db_storage
        out_root.mkdir(parents=True, exist_ok=True)
        report = DecryptReport(account_id=self.out_db_storage.parent.parent.name, out_root=out_root)
        report.discovered = len(sources)
        plan = plan_decrypt(sources, self.db_storage, out_root, key_fp=self._key_fp())
        for item in plan:
            name = str(item.src.relative_to(self.db_storage)).replace("\\", "/")
            if incremental and not item.stale:
                report.skipped += 1
                if progress:
                    progress("skip", name, f"{item.size / 1e6:.1f}MB")
                continue
            if progress:
                progress("decrypt", name, "")
            try:
                decrypt_file(item.src, item.dst, self.master_key)
                report.decrypted += 1
                if progress:
                    progress("ok", name, f"{item.size / 1e6:.1f}MB")
            except Exception as exc:  # never let one bad DB abort the batch
                report.failed.append((name, str(exc)))
                if progress:
                    progress("fail", name, str(exc))
        return report

    def verify(self) -> bool:
        """Deep-verify every output DB: quick_check plus manifest sha256 match."""
        ok_all = True
        for db in sorted(self.out_db_storage.rglob("*.db")):
            try:
                smoke_test(db)
                man = _read_manifest(db)
                if man is None or man.get("verified") is not True:
                    ok_all = False
                    continue
                expected = man.get("dst_sha256")
                if isinstance(expected, str) and expected and _sha256_file(db) != expected:
                    ok_all = False
            except (DecryptError, OSError):
                ok_all = False
        return ok_all
