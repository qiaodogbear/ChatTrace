"""Round-3 hardening regression tests (third-audit findings)."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from pathlib import Path

import pytest
from Cryptodome.Cipher import AES

from chattrace import cli
from chattrace.config import KeyagentError
from chattrace.keyagent import keystore, version_map
from chattrace.keyagent.account import Account
from chattrace.keyagent.agent import CaptureOutcome, CaptureStats
from chattrace.models import AnchorSet, KeyInfo
from chattrace.service import decryptor
from chattrace.service.decryptor import (
    DecryptError,
    DecryptService,
    manifest_path_for,
    smoke_test,
)

MASTER = bytes(range(32))
WRONG = bytes(reversed(range(32)))
SALT = bytes(range(16, 32))
PAGE = 4096
RESERVE = 80


def _encrypt_pages(pages: list[bytes], master: bytes = MASTER) -> bytes:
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


def _pages_of(db_path: Path) -> list[bytes]:
    plain = db_path.read_bytes()
    n = (len(plain) + PAGE - 1) // PAGE
    padded = plain.ljust(n * PAGE, b"\x00")
    return [padded[i:i + PAGE] for i in range(0, len(padded), PAGE)]


def _tiny_db(path: Path, *, with_msg: bool = True) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
    con.execute("INSERT INTO items VALUES (1, 'alpha'), (2, 'beta')")
    if with_msg:
        con.execute("CREATE TABLE Msg_demo (id INTEGER PRIMARY KEY, message_content BLOB)")
    con.commit()
    con.close()
    return path


def _make_account(tmp_path: Path, master: bytes = MASTER) -> Account:
    plain = _tiny_db(tmp_path / "plain.db")
    acct_dir = tmp_path / "acct"
    msg = acct_dir / "db_storage" / "message"
    msg.mkdir(parents=True, exist_ok=True)
    src = msg / "message_0.db"
    src.write_bytes(_encrypt_pages(_pages_of(plain), master))
    return Account(account_id="acct", account_dir=acct_dir, message_db=src)


def _key(password: bytes = MASTER) -> KeyInfo:
    return KeyInfo(account_id="acct", wechat_version="9.9.9.9", password=password, source="manual", verified=True)


# ---------------------------------------------------------------- decryptor

def test_smoke_test_wraps_unicode_decode_error(monkeypatch, tmp_path):
    class _FakeCon:
        text_factory = None

        def execute(self, *a, **k):
            raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")

        def close(self):
            pass

    monkeypatch.setattr(decryptor.sqlite3, "connect", lambda *a, **k: _FakeCon())
    with pytest.raises(DecryptError) as ei:
        smoke_test(tmp_path / "x.db")
    assert isinstance(ei.value.__cause__, UnicodeDecodeError)


def test_smoke_test_rejects_non_utf8_tail_corruption(tmp_path):
    p = _tiny_db(tmp_path / "plain.db")
    con = sqlite3.connect(p)
    for i in range(500):
        con.execute("INSERT INTO items(name) VALUES (?)", ("x" * 200,))
    con.commit()
    con.close()
    data = bytearray(p.read_bytes())
    n = len(data) // PAGE
    assert n >= 3
    for k in range(n):
        data[k * PAGE + 4016:(k + 1) * PAGE] = b"\xa3" * 80
    bad = tmp_path / "bad.db"
    bad.write_bytes(data)
    with pytest.raises(DecryptError):
        smoke_test(bad)


def test_manifest_write_failure_keeps_old_output(tmp_path, monkeypatch):
    account = _make_account(tmp_path)
    out = tmp_path / "out"
    svc = DecryptService(account.account_dir / "db_storage", MASTER, out)
    assert svc.run(verify_key=False).decrypted == 1
    dst = out / "message" / "message_0.db"
    old_bytes = dst.read_bytes()
    mp = manifest_path_for(dst)
    old_manifest = mp.read_text(encoding="utf-8")
    st = account.message_db.stat()
    os.utime(account.message_db, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))

    def boom(*a, **k):
        raise OSError(28, "simulated disk full")

    monkeypatch.setattr(decryptor, "_write_json_tmp", boom)
    rep = svc.run(verify_key=False)
    assert rep.decrypted == 0 and rep.failed
    assert dst.read_bytes() == old_bytes
    assert mp.read_text(encoding="utf-8") == old_manifest


def test_source_change_during_validation_fails_without_publish(tmp_path, monkeypatch):
    account = _make_account(tmp_path)
    out = tmp_path / "out"
    svc = DecryptService(account.account_dir / "db_storage", MASTER, out)
    real_smoke = decryptor.smoke_test
    state = {"first": True}

    def smoke_and_touch(p):
        if state["first"]:
            state["first"] = False
            st = account.message_db.stat()
            os.utime(account.message_db, ns=(st.st_atime_ns, st.st_mtime_ns + 5_000_000))
        return real_smoke(p)

    monkeypatch.setattr(decryptor, "smoke_test", smoke_and_touch)
    rep = svc.run(verify_key=False)
    assert rep.decrypted == 0 and rep.failed
    assert not (out / "message" / "message_0.db").exists()
    monkeypatch.setattr(decryptor, "smoke_test", real_smoke)
    rep2 = svc.run(verify_key=False)
    assert rep2.decrypted == 1 and not rep2.failed


def test_manifest_field_tampering_marks_stale(tmp_path):
    account = _make_account(tmp_path)
    out = tmp_path / "out"
    svc = DecryptService(account.account_dir / "db_storage", MASTER, out)
    assert svc.run(verify_key=False).decrypted == 1
    dst = out / "message" / "message_0.db"
    mp = manifest_path_for(dst)
    original = json.loads(mp.read_text(encoding="utf-8"))
    assert svc.status()["ready"] == 1
    mutations = [
        ("source_size", original["source_size"] + 1),
        ("source_mtime_ns", original["source_mtime_ns"] + 1),
        ("verified", False),
        ("schema", 999),
        ("decryptor_version", "0.0.0"),
        ("key_fp", "0000000000000000"),
    ]
    for field, value in mutations:
        man = dict(original)
        man[field] = value
        mp.write_text(json.dumps(man), encoding="utf-8")
        assert svc.status()["ready"] == 0, field
    mp.write_text(json.dumps(original), encoding="utf-8")
    assert svc.status()["ready"] == 1


def test_dst_size_mismatch_marks_stale(tmp_path):
    account = _make_account(tmp_path)
    out = tmp_path / "out"
    svc = DecryptService(account.account_dir / "db_storage", MASTER, out)
    svc.run(verify_key=False)
    dst = out / "message" / "message_0.db"
    dst.write_bytes(dst.read_bytes() + b"\x00")
    assert svc.status()["ready"] == 0


def test_empty_schema_db_rejected(tmp_path):
    p = tmp_path / "empty.db"
    con = sqlite3.connect(p)
    con.execute("CREATE TABLE t (x)")
    con.execute("DROP TABLE t")
    con.commit()
    con.close()
    with pytest.raises(DecryptError) as ei:
        smoke_test(p)
    assert "empty schema" in str(ei.value)


def test_msg_check_depends_on_message_parent_dir(tmp_path):
    p = _tiny_db(tmp_path / "message_like.db", with_msg=False)
    assert smoke_test(p) >= 1  # parent dir is not "message" → no Msg_ requirement
    with pytest.raises(DecryptError):
        smoke_test(_tiny_db(tmp_path / "message" / "message_0.db", with_msg=False))


def test_quick_check_rejects_structural_corruption(tmp_path):
    p = tmp_path / "multi.db"
    con = sqlite3.connect(p)
    con.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
    for i in range(300):
        con.execute("INSERT INTO items(name) VALUES (?)", ("y" * 100,))
    con.commit()
    con.close()
    data = bytearray(p.read_bytes())
    assert len(data) >= 8192
    data[4096] ^= 0xFF
    p.write_bytes(data)
    # sqlite_master (page 1) is still readable → only quick_check can catch this corruption
    c = sqlite3.connect(p)
    assert c.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()[0] >= 1
    c.close()
    with pytest.raises(DecryptError) as ei:
        smoke_test(p)
    assert ("quick_check" in str(ei.value)) or ("smoke test" in str(ei.value))


def test_anchor_cache_handles_corrupt_shapes(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "la"))
    p = version_map.anchor_cache_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    a = AnchorSet(wechat_version="3.3.3.3", entry=1, mmv1_ref=2, magic_check=3)
    for payload in ("not json", '{"anchors": 5}', '{"anchors": null}',
                    '{"anchors": [{"wechat_version": ["x"]}]}', '{"anchors": [null, {"wechat_version": 3}]}'):
        p.write_text(payload, encoding="utf-8")
        version_map.save_anchor_cache([a])
        assert version_map.resolve_anchors("3.3.3.3").entry == 1


def test_load_key_warns_only_for_explicit_missing_version(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "la"))
    keystore.store_key(_key())
    capsys.readouterr()
    assert keystore.load_key("acct").password == MASTER
    assert "warning" not in capsys.readouterr().err.lower()
    keystore.load_key("acct", "8.8.8.8")
    assert "warning" in capsys.readouterr().err.lower()


# ---------------------------------------------------------------- CLI / ensure

def test_ensure_decrypted_uses_key_fingerprint(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "la"))
    account = _make_account(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(cli.keystore, "load_key", lambda *a, **k: _key(MASTER))
    monkeypatch.setattr(cli, "test_key_against_db", lambda pw, db: (True, "ok"))
    assert cli._ensure_decrypted(account, str(out), quiet=True) == out
    assert (out / "message" / "message_0.db").is_file()
    # wrong stored key → manifest key_fp mismatch → must not silently trust old outputs
    monkeypatch.setattr(cli.keystore, "load_key", lambda *a, **k: _key(WRONG))
    with pytest.raises(KeyagentError) as ei:
        cli._ensure_decrypted(account, str(out), quiet=True)
    assert ei.value.code == 10


def test_ensure_decrypted_without_key_trusts_manifest_only(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "la"))
    account = _make_account(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(cli.keystore, "load_key", lambda *a, **k: _key(MASTER))
    monkeypatch.setattr(cli, "test_key_against_db", lambda pw, db: (True, "ok"))
    cli._ensure_decrypted(account, str(out), quiet=True)
    def no_key(*a, **k):
        raise KeyagentError(9, "no stored key for acct")
    monkeypatch.setattr(cli.keystore, "load_key", no_key)
    assert cli._ensure_decrypted(account, str(out), quiet=True) == out
    manifest_path_for(out / "message" / "message_0.db").unlink()
    with pytest.raises(KeyagentError) as ei:
        cli._ensure_decrypted(account, str(out), quiet=True)
    assert ei.value.code == 9


def test_ensure_decrypted_rejects_missing_sources(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "la"))
    acct_dir = tmp_path / "acct"
    (acct_dir / "db_storage" / "message").mkdir(parents=True)
    account = Account(account_id="acct", account_dir=acct_dir, message_db=acct_dir / "db_storage" / "message" / "message_0.db")
    out = tmp_path / "out"
    (out / "message").mkdir(parents=True)
    (out / "message" / "message_0.db").write_bytes(b"legacy plaintext")
    def no_key(*a, **k):
        raise KeyagentError(9, "no key")
    monkeypatch.setattr(cli.keystore, "load_key", no_key)
    with pytest.raises(KeyagentError) as ei:
        cli._ensure_decrypted(account, str(out), quiet=True)
    assert ei.value.code == 10


def test_cli_data_decrypt_bad_key_returns_10(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "la"))
    account = _make_account(tmp_path)
    monkeypatch.setattr(cli.keystore, "load_key", lambda *a, **k: _key(WRONG))
    monkeypatch.setattr(cli, "test_key_against_db", lambda pw, db: (False, "HMAC mismatch"))
    rc = cli.main(["data", "decrypt", "--account-dir", str(account.account_dir)])
    assert rc == 10
    assert "does not validate" in capsys.readouterr().err


def test_cli_wal_warnings(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "la"))
    account = _make_account(tmp_path)
    monkeypatch.setattr(cli.keystore, "load_key", lambda *a, **k: _key(MASTER))
    monkeypatch.setattr(cli, "test_key_against_db", lambda pw, db: (True, "ok"))
    (account.message_db.with_name("message_0.db-wal")).write_bytes(b"wal")
    rc = cli.main(["data", "status", "--account-dir", str(account.account_dir)])
    out = capsys.readouterr().out
    assert rc == 0 and "wal is non-empty" in out
    rc2 = cli.main(["data", "decrypt", "--account-dir", str(account.account_dir)])
    err = capsys.readouterr().err
    assert rc2 == 0 and "wal is non-empty" in err


def test_cli_doctor_all_versions_labels(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "la"))
    exe = tmp_path / "Weixin.exe"
    exe.write_bytes(b"MZ")
    versions = [(f"1.0.0.{i}", tmp_path / f"1.0.0.{i}" / "Weixin.dll") for i in range(5)]
    versions.append(("embedded", tmp_path / "9.9.9.9" / "Weixin.dll"))
    monkeypatch.setattr(cli.wechat_state, "find_weixin_exe", lambda: exe)
    monkeypatch.setattr(cli.wechat_state, "installed_wechat_versions", lambda: versions)
    monkeypatch.setattr(cli.version_map, "resolve_anchors",
                        lambda label: AnchorSet(wechat_version=label, entry=1, mmv1_ref=2, magic_check=3))
    rc = cli.main(["doctor"])
    out = capsys.readouterr().out
    assert rc == 0
    for i in range(5):
        assert f"anchors[1.0.0.{i}]" in out
    assert "anchors[9.9.9.9]" in out and "anchors[embedded]" not in out


def _keyagent_fixture(tmp_path: Path):
    verdir = tmp_path / "wx" / "9.9.9.9"
    verdir.mkdir(parents=True)
    exe = verdir / "Weixin.exe"
    exe.write_bytes(b"MZ")
    dll = verdir / "Weixin.dll"
    dll.write_bytes(b"MZ")
    acct_dir = tmp_path / "acct"
    (acct_dir / "db_storage" / "message").mkdir(parents=True)
    (acct_dir / "db_storage" / "message" / "message_0.db").write_bytes(b"x")
    return exe, dll, acct_dir


def test_cli_keyagent_run_embedded_uses_dirname_label(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "la"))
    exe, dll, acct_dir = _keyagent_fixture(tmp_path)
    monkeypatch.setattr(cli.wechat_state, "is_weixin_running", lambda: False)
    monkeypatch.setattr(cli.wechat_state, "find_weixin_exe", lambda: exe)
    monkeypatch.setattr(cli.wechat_state, "installed_wechat_versions", lambda: [("embedded", dll)])
    monkeypatch.setattr(cli.version_map, "resolve_anchors", lambda label: None)
    located = {}
    def fake_locate(dll_path, wechat_version="unknown"):
        located["path"] = Path(dll_path)
        located["version"] = wechat_version
        return AnchorSet(wechat_version=wechat_version, entry=1, mmv1_ref=2, magic_check=3)
    monkeypatch.setattr(cli, "locate_anchors", fake_locate)
    saved = []
    monkeypatch.setattr(cli.version_map, "save_anchor_cache", lambda a: saved.extend(a))
    key = _key(MASTER)
    captured = {}
    def fake_capture(exe_arg, anchors, message_db, **kw):
        captured["anchors"] = anchors
        return CaptureOutcome(key=key, stats=CaptureStats())
    monkeypatch.setattr(cli, "capture_key", fake_capture)
    rc = cli.main(["keyagent", "run", "--account-dir", str(acct_dir), "--observe-ms", "1"])
    assert rc == 0
    assert located == {"path": dll, "version": "9.9.9.9"}
    assert saved and saved[0].wechat_version == "9.9.9.9"
    assert captured["anchors"].wechat_version == "9.9.9.9"


def test_cli_keyagent_run_explicit_exe_str(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "la"))
    exe, dll, acct_dir = _keyagent_fixture(tmp_path)
    monkeypatch.setattr(cli.wechat_state, "is_weixin_running", lambda: False)
    monkeypatch.setattr(cli.wechat_state, "installed_wechat_versions", lambda: [])
    monkeypatch.setattr(cli.version_map, "resolve_anchors", lambda label: None)
    located = {}
    def fake_locate(dll_path, wechat_version="unknown"):
        located["version"] = wechat_version
        located["path"] = Path(dll_path)
        return AnchorSet(wechat_version=wechat_version, entry=1, mmv1_ref=2, magic_check=3)
    monkeypatch.setattr(cli, "locate_anchors", fake_locate)
    monkeypatch.setattr(cli.version_map, "save_anchor_cache", lambda a: None)
    key = _key(MASTER)
    monkeypatch.setattr(cli, "capture_key", lambda *a, **k: CaptureOutcome(key=key, stats=CaptureStats()))
    rc = cli.main(["keyagent", "run", "--account-dir", str(acct_dir), "--weixin-exe", str(exe), "--observe-ms", "1"])
    assert rc == 0
    assert located == {"path": dll, "version": "9.9.9.9"}


# ---------------------------------------------------------------- webui

def test_db_for_account_requires_fresh_manifest(tmp_path, monkeypatch):
    from chattrace import config
    from chattrace.webui import server

    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "la"))
    account = _make_account(tmp_path)
    out = config.account_decrypted_dir(account.account_id)
    assert server._db_for_account(account) is None
    svc = DecryptService(account.account_dir / "db_storage", MASTER, out)
    assert svc.run(verify_key=False).decrypted == 1
    assert server._db_for_account(account) is not None
    manifest_path_for(out / "message" / "message_0.db").unlink()
    assert server._db_for_account(account) is None


def test_run_continues_after_unexpected_exception(tmp_path, monkeypatch):
    account = _make_account(tmp_path)
    msg_dir = account.account_dir / "db_storage" / "message"
    (msg_dir / "message_1.db").write_bytes((msg_dir / "message_0.db").read_bytes())
    out = tmp_path / "out"
    svc = DecryptService(account.account_dir / "db_storage", MASTER, out)
    real_decrypt = decryptor.decrypt_file
    calls = {"n": 0}
    def flaky(src, dst, key):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("boom")
        return real_decrypt(src, dst, key)
    monkeypatch.setattr(decryptor, "decrypt_file", flaky)
    rep = svc.run(verify_key=False)
    assert len(rep.failed) == 1 and rep.decrypted == 1


def test_quick_check_non_ok_result_rejected(monkeypatch, tmp_path):
    class _Con:
        text_factory = None
        def execute(self, sql, *a, **k):
            class _R:
                def fetchone(self_inner):
                    return ("*** in database main ***",)
            return _R()
        def close(self):
            pass
    monkeypatch.setattr(decryptor.sqlite3, "connect", lambda *a, **k: _Con())
    with pytest.raises(DecryptError) as ei:
        smoke_test(tmp_path / "x.db")
    assert "quick_check" in str(ei.value)


def test_load_anchor_cache_tolerates_malformed_shapes(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "la"))
    p = version_map.anchor_cache_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    for payload in ("[]", "[1,2]", '{"anchors": 5}', '{"anchors": null}', '{"anchors": [1, null]}', '{"anchors": [{"wechat_version": ["x"]}]}'):
        p.write_text(payload, encoding="utf-8")
        cache = version_map.load_anchor_cache()
        assert "4.1.12.55" in cache
        assert version_map.resolve_anchors("4.1.12.55").entry == 0x353BC60


def test_cli_keyagent_explicit_exe_ignores_other_install_anchors(tmp_path, monkeypatch):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "la"))
    exe, dll, acct_dir = _keyagent_fixture(tmp_path)
    other = tmp_path / "other_install" / "1.2.3.4"
    other.mkdir(parents=True)
    other_dll = other / "Weixin.dll"
    other_dll.write_bytes(b"MZ")
    monkeypatch.setattr(cli.wechat_state, "is_weixin_running", lambda: False)
    monkeypatch.setattr(cli.wechat_state, "installed_wechat_versions", lambda: [("1.2.3.4", other_dll)])
    def fake_resolve(label):
        if label == "1.2.3.4":
            return AnchorSet(wechat_version="1.2.3.4", entry=9, mmv1_ref=9, magic_check=9)
        return None
    monkeypatch.setattr(cli.version_map, "resolve_anchors", fake_resolve)
    located = {}
    def fake_locate(dll_path, wechat_version="unknown"):
        located["version"] = wechat_version
        located["path"] = Path(dll_path)
        return AnchorSet(wechat_version=wechat_version, entry=1, mmv1_ref=2, magic_check=3)
    monkeypatch.setattr(cli, "locate_anchors", fake_locate)
    monkeypatch.setattr(cli.version_map, "save_anchor_cache", lambda a: None)
    key = _key(MASTER)
    got = {}
    def fake_capture(exe_arg, anchors, message_db, **kw):
        got["version"] = anchors.wechat_version
        return CaptureOutcome(key=key, stats=CaptureStats())
    monkeypatch.setattr(cli, "capture_key", fake_capture)
    rc = cli.main(["keyagent", "run", "--account-dir", str(acct_dir), "--weixin-exe", str(exe), "--observe-ms", "1"])
    assert rc == 0
    assert located == {"version": "9.9.9.9", "path": dll}
    assert got["version"] == "9.9.9.9"


def test_webui_db_for_account_rejects_key_mismatch(tmp_path, monkeypatch):
    from chattrace import config
    from chattrace.webui import server

    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "la"))
    account = _make_account(tmp_path)
    out = config.account_decrypted_dir(account.account_id)
    assert DecryptService(account.account_dir / "db_storage", MASTER, out).run(verify_key=False).decrypted == 1
    monkeypatch.setattr(server.keystore, "load_key", lambda *a, **k: _key(WRONG))
    assert server._db_for_account(account) is None


def test_run_verifies_key_by_default(tmp_path, monkeypatch):
    import chattrace.keyagent.verify as verify_mod
    account = _make_account(tmp_path)
    svc = DecryptService(account.account_dir / "db_storage", MASTER, tmp_path / "out")
    monkeypatch.setattr(verify_mod, "test_key_against_db", lambda pw, db: (False, "HMAC mismatch"))
    with pytest.raises(DecryptError) as ei:
        svc.run()
    assert "does not validate" in str(ei.value)
    monkeypatch.setattr(verify_mod, "test_key_against_db", lambda pw, db: (True, "ok"))
    rep = svc.run()
    assert rep.decrypted == 1


def test_manifest_records_dst_hash_and_tamper_detected(tmp_path):
    account = _make_account(tmp_path)
    out = tmp_path / "out"
    svc = DecryptService(account.account_dir / "db_storage", MASTER, out)
    rep = svc.run(verify_key=False)
    assert rep.decrypted == 1
    dst = out / "message" / "message_0.db"
    man = json.loads(manifest_path_for(dst).read_text(encoding="utf-8"))
    assert man["dst_sha256"] == hashlib.sha256(dst.read_bytes()).hexdigest()
    assert man["dst_size"] == dst.stat().st_size
    assert man["dst_mtime_ns"] == dst.stat().st_mtime_ns
    assert svc.verify() is True
    old_atime, old_mtime = dst.stat().st_atime_ns, dst.stat().st_mtime_ns
    data = bytearray(dst.read_bytes())
    data[5000] ^= 0xFF
    dst.write_bytes(bytes(data))
    os.utime(dst, ns=(old_atime, old_mtime))
    assert svc.status()["ready"] == 1
    try:
        smoke_test(dst)
        smoke_ok = True
    except DecryptError:
        smoke_ok = False
    assert smoke_ok is True
    assert svc.verify() is False


def test_webui_decrypt_logs_wal_warning(tmp_path, monkeypatch):
    from chattrace.keyagent import verify as verify_mod
    from chattrace.webui import server
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "la"))
    account = _make_account(tmp_path)
    msg = account.account_dir / "db_storage" / "message" / "message_0.db"
    (msg.with_name("message_0.db-wal")).write_bytes(b"wal")
    monkeypatch.setattr(server.keystore, "load_key", lambda *a, **k: _key(MASTER))
    monkeypatch.setattr(verify_mod, "test_key_against_db", lambda pw, db: (True, "ok"))
    captured = {}
    def fake_start(kind, title, fn):
        task = server.Task(kind, title)
        try:
            task.result = fn(task)
            task.status = "done"
        except Exception as exc:
            captured["error"] = str(exc)
            task.status = "failed"
        captured["task"] = task
        return task.id
    monkeypatch.setattr(server.TASKS, "start", fake_start)
    handler = object.__new__(server.ChatTraceHandler)
    handler._require_account = lambda: account
    out = handler._api_decrypt({})
    assert "task_id" in out
    msgs = [e["msg"] for e in captured["task"].log]
    assert any("-wal 非空" in m for m in msgs), msgs
    assert captured["task"].status == "done", captured.get("error")


def test_db_for_account_cache_hits_and_invalidates(tmp_path, monkeypatch):
    from chattrace import config
    from chattrace.webui import server
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "la"))
    server._DB_CACHE.clear()
    account = _make_account(tmp_path)
    out = config.account_decrypted_dir(account.account_id)
    assert server._db_for_account(account) is None
    DecryptService(account.account_dir / "db_storage", MASTER, out).run(verify_key=False)
    calls = {"n": 0}
    real = server._db_for_account_uncached
    def counting(*a, **k):
        calls["n"] += 1
        return real(*a, **k)
    monkeypatch.setattr(server, "_db_for_account_uncached", counting)
    assert server._db_for_account(account) is not None
    assert calls["n"] == 1
    assert server._db_for_account(account) is not None
    assert calls["n"] == 1
    manifest_path_for(out / "message" / "message_0.db").unlink()
    assert server._db_for_account(account) is None
    assert calls["n"] == 2
    server._DB_CACHE.clear()


def test_decrypt_failed_constant_is_ten():
    from chattrace.config import ERR_DECRYPT_FAILED
    assert ERR_DECRYPT_FAILED == 10
