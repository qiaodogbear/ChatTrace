"""Regression tests for the hardened decryptor (local fork of ChatTrace 0.5.1)."""
from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import struct
from pathlib import Path

import pytest
from Cryptodome.Cipher import AES

from chattrace.config import sqlite_ro_uri
from chattrace.keyagent import keystore, version_map
from chattrace.models import AnchorSet
from chattrace.service.decryptor import (
    DecryptError,
    DecryptService,
    key_fingerprint,
    manifest_path_for,
    smoke_test,
    wal_pending,
)

PAGE = 4096
RESERVE = 80
MASTER = bytes(range(32))
WRONG = bytes(reversed(range(32)))
SALT = bytes(range(16, 32))


def encrypt_pages(pages: list[bytes], master: bytes = MASTER) -> bytes:
    # Simplified WeChat 4.x page layout (same as tests/test_decryptor.py): the trailing
    # 80-byte reserve is kept from the plaintext page so the decrypted output is a valid
    # SQLite database. HMAC header validation is covered by tests/test_verify.py.
    key = hashlib.pbkdf2_hmac("sha512", master, SALT, 256000, dklen=32)
    out = bytearray()
    for idx, plain in enumerate(pages, start=1):
        assert len(plain) == PAGE
        iv = plain[-RESERVE:-RESERVE + 16]
        if idx == 1:
            body = plain[16:-RESERVE]
            out += SALT
        else:
            body = plain[:-RESERVE]
        out += AES.new(key, AES.MODE_CBC, iv).encrypt(body)
        out += plain[-RESERVE:]
    return bytes(out)


def pages_of(db_path: Path) -> list[bytes]:
    plain = db_path.read_bytes()
    n = (len(plain) + PAGE - 1) // PAGE
    padded = plain.ljust(n * PAGE, b"\x00")
    return [padded[i:i + PAGE] for i in range(0, len(padded), PAGE)]


def tiny_db(path: Path, *, with_msg: bool = True) -> Path:
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
    con.execute("INSERT INTO items VALUES (1, 'alpha'), (2, 'beta')")
    if with_msg:
        con.execute("CREATE TABLE Msg_demo (id INTEGER PRIMARY KEY, message_content BLOB)")
    con.commit()
    con.close()
    return path


def make_account(tmp_path: Path, *, master: bytes = MASTER, with_msg: bool = True):
    plain = tiny_db(tmp_path / "plain.db", with_msg=with_msg)
    root = tmp_path / "acct" / "db_storage"
    msg = root / "message"
    msg.mkdir(parents=True)
    src = msg / "message_0.db"
    src.write_bytes(encrypt_pages(pages_of(plain), master))
    return root, src


def test_wrong_key_run_leaves_no_output_and_never_skips_second_time(tmp_path):
    root, src = make_account(tmp_path)
    out = tmp_path / "decrypted"
    svc = DecryptService(root, WRONG, out)
    rep = svc.run(verify_key=False)
    assert rep.decrypted == 0 and rep.skipped == 0 and rep.failed
    assert not (out / "message" / "message_0.db").exists()
    assert not manifest_path_for(out / "message" / "message_0.db").exists()
    status = svc.status()
    assert status["ready"] == 0 and status["total"] == 1
    rep2 = svc.run(verify_key=False)
    assert rep2.decrypted == 0 and rep2.skipped == 0 and rep2.failed


def test_good_key_writes_manifest_and_skips_fresh(tmp_path):
    root, src = make_account(tmp_path)
    out = tmp_path / "decrypted"
    svc = DecryptService(root, MASTER, out)
    rep = svc.run(verify_key=False)
    assert rep.decrypted == 1 and not rep.failed
    dst = out / "message" / "message_0.db"
    assert dst.is_file()
    text = manifest_path_for(dst).read_text(encoding="utf-8")
    man = json.loads(text)
    assert man["schema"] == 1 and man["verified"] is True
    assert man["key_fp"] == key_fingerprint(MASTER)
    assert man["source_size"] == src.stat().st_size
    assert man["source_mtime_ns"] == src.stat().st_mtime_ns
    assert MASTER.hex() not in text
    con = sqlite3.connect(dst)
    assert con.execute("SELECT COUNT(*) FROM items").fetchone()[0] == 2
    con.close()
    rep2 = svc.run(verify_key=False)
    assert rep2.decrypted == 0 and rep2.skipped == 1
    svc_wrong = DecryptService(root, WRONG, out)
    assert svc_wrong.status()["ready"] == 0
    rep_wrong = svc_wrong.run(verify_key=False)
    assert rep_wrong.decrypted == 0 and rep_wrong.failed
    assert dst.is_file() and json.loads(manifest_path_for(dst).read_text(encoding="utf-8"))["key_fp"] == key_fingerprint(MASTER)


def test_missing_manifest_marks_output_stale(tmp_path):
    root, src = make_account(tmp_path)
    out = tmp_path / "decrypted"
    svc = DecryptService(root, MASTER, out)
    assert svc.run(verify_key=False).decrypted == 1
    dst = out / "message" / "message_0.db"
    manifest_path_for(dst).unlink()
    assert svc.status()["ready"] == 0
    assert svc.run(verify_key=False).decrypted == 1


def test_source_change_and_wrong_key_status(tmp_path):
    root, src = make_account(tmp_path)
    out = tmp_path / "decrypted"
    svc = DecryptService(root, MASTER, out)
    svc.run(verify_key=False)
    assert DecryptService(root, WRONG, out).status()["ready"] == 0
    assert DecryptService(root, b"", out).status()["ready"] == 1
    import os
    st = src.stat()
    os.utime(src, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))
    assert svc.status()["ready"] == 0
    assert DecryptService(root, b"", out).status()["ready"] == 0


def test_smoke_test_rejects_garbage_and_message_db_without_msg_table(tmp_path):
    bad = tmp_path / "bad.db"
    bad.write_bytes(b"not a database" * 400)
    with pytest.raises(DecryptError):
        smoke_test(bad)
    msg_dir = tmp_path / "message"
    msg_dir.mkdir()
    db = tiny_db(msg_dir / "message_0.db", with_msg=False)
    with pytest.raises(DecryptError):
        smoke_test(db)
    ok_db = tiny_db(msg_dir / "message_1.db")
    assert smoke_test(ok_db) >= 2


def test_failed_run_keeps_old_good_output_and_good_key_heals(tmp_path):
    root, src = make_account(tmp_path)
    out = tmp_path / "decrypted"
    svc = DecryptService(root, MASTER, out)
    svc.run(verify_key=False)
    dst = out / "message" / "message_0.db"
    old_bytes = dst.read_bytes()
    dst.write_bytes(b"corrupt")
    manifest_path_for(dst).unlink()
    assert svc.status()["ready"] == 0
    rep_wrong = DecryptService(root, WRONG, out).run(verify_key=False)
    assert rep_wrong.decrypted == 0 and rep_wrong.failed
    assert dst.read_bytes() == b"corrupt"
    assert svc.run(verify_key=False).decrypted == 1
    assert dst.read_bytes() == old_bytes


def test_wal_pending_detection(tmp_path):
    root, src = make_account(tmp_path)
    assert wal_pending([src]) == []
    (src.with_name(src.name + "-wal")).write_bytes(b"wal data")
    assert wal_pending([src]) == ["message_0.db"]
    svc = DecryptService(root, MASTER, tmp_path / "out")
    assert svc.status()["wal_pending"] == ["message_0.db"]


def test_sqlite_ro_uri_and_read(tmp_path):
    weird = tmp_path / "x [y] #1 %2 中文"
    weird.mkdir()
    db = tiny_db(weird / "a #b %2 c.db")
    uri = sqlite_ro_uri(db)
    assert uri.startswith("file:///") and uri.endswith("?mode=ro")
    con = sqlite3.connect(uri, uri=True)
    assert con.execute("SELECT COUNT(*) FROM items").fetchone()[0] == 2
    con.close()


def test_anchor_cache_upsert_preserves_other_versions(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "la"))
    a = AnchorSet(wechat_version="1.1.1.1", entry=0x10, mmv1_ref=0x20, magic_check=0x30)
    b = AnchorSet(wechat_version="2.2.2.2", entry=0x11, mmv1_ref=0x21, magic_check=0x31)
    c = AnchorSet(wechat_version="2.2.2.2", entry=0x99, mmv1_ref=0x88, magic_check=0x77)
    version_map.save_anchor_cache([a])
    version_map.save_anchor_cache([b])
    version_map.save_anchor_cache([c])
    assert version_map.resolve_anchors("1.1.1.1").entry == 0x10
    assert version_map.resolve_anchors("2.2.2.2").entry == 0x99


def test_key_file_sanitizes_version_tag(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "la"))
    p = keystore.key_file("acc", "../../evil")
    assert p.parent == keystore.keys_dir()
    assert "/" not in p.name and "\\" not in p.name
