#!/usr/bin/env python3
"""VaultKit self-test: python3 selftest.py (requires cryptography)."""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import vaultkit as vk  # noqa: E402

CFID = "CRED-VKTEST-01"
PW = "correct horse battery staple"
PLAIN = json.dumps({
    "cred_id": CFID,
    "system": "VaultKit test system",
    "username": "demo-user",
    "secret": "VK-TEST-SECRET-2026-OK",
    "url": "https://example.invalid",
}, ensure_ascii=False).encode("utf-8")

PASSED = []


def ok(name):
    PASSED.append(name)
    print(f"  PASS  {name}")


def expect_error(name, exc_type, fn):
    try:
        fn()
    except exc_type:
        ok(name)
        return
    except Exception as exc:  # noqa: BLE001
        raise AssertionError(f"{name}: raised {type(exc).__name__} instead of {exc_type.__name__}: {exc}") from exc
    raise AssertionError(f"{name}: no error raised")


def _pipe_line(text):
    r, w = os.pipe()
    os.write(w, (text + "\n").encode("utf-8"))
    os.close(w)
    return r


def run_cli(args, pass_pw=None, stdin_bytes=None):
    full = [sys.executable, str(HERE / "vaultkit.py")] + list(args)
    pass_fds, fd = (), None
    input_bytes = stdin_bytes
    if pass_pw is not None:
        if os.name == "nt":
            # Windows does not support subprocess pass_fds; use stdin (fd 0) for the test channel.
            if stdin_bytes is not None:
                raise RuntimeError("On Windows stdin cannot carry both ciphertext and password")
            full += ["--pass-fd", "0"]
            input_bytes = (pass_pw + "\n").encode("utf-8")
        else:
            fd = _pipe_line(pass_pw)
            full += ["--pass-fd", str(fd)]
            pass_fds = (fd,)
    try:
        cp = subprocess.run(full, input=input_bytes, capture_output=True, pass_fds=pass_fds, timeout=60)
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
    return cp


def main():
    print("== module round-trip ==")
    armor = vk.encrypt_bytes(CFID, PW, PLAIN)
    assert armor.startswith(vk.ARMOR_BEGIN)
    assert "VK-TEST-SECRET-2026-OK" not in armor
    env = vk.parse_envelope(armor)
    info = vk.envelope_info(env)
    assert info["cred_id"] == CFID and info["aead"] == "AES-256-GCM"
    assert vk.decrypt_envelope(env, PW) == PLAIN
    ok("encrypt -> parse -> decrypt with the right password")
    ok("ciphertext text does not contain the plaintext secret")

    expect_error("wrong password is rejected", vk.BadPassword, lambda: vk.decrypt_envelope(env, "wrong-password"))

    tampered = json.loads(json.dumps(env))
    ct = tampered["ct"]
    tampered["ct"] = ct[:10] + ("A" if ct[10] != "A" else "B") + ct[11:]
    expect_error("tampered ciphertext is rejected", vk.BadPassword, lambda: vk.decrypt_envelope(tampered, PW))
    ok("modified ciphertext fails to decrypt")

    moved = json.loads(json.dumps(env))
    moved["cred_id"] = "CRED-VKTEST-02"
    expect_error("changed cred_id is rejected", vk.BadPassword, lambda: vk.decrypt_envelope(moved, PW))
    ok("changed cred_id fails to decrypt (AAD binding)")

    expect_error("invalid cred_id is rejected", vk.VaultKitError, lambda: vk.encrypt_bytes("bad/id", PW, PLAIN))

    print("== text-container formats ==")
    wrapped = "Some notes\n\n```\n" + vk.encrypt_bytes(CFID, PW, PLAIN) + "```\nEnd\n"
    assert vk.decrypt_envelope(vk.parse_envelope(wrapped), PW) == PLAIN
    ok("ciphertext wrapped in a Markdown code block is parsed")

    naked = json.dumps(env, ensure_ascii=False)
    assert vk.decrypt_envelope(vk.parse_envelope(naked), PW) == PLAIN
    ok("raw JSON envelope is parsed")

    print("== CLI end-to-end (--pass-fd test channel) ==")
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        src = td / "plain.json"
        out = td / "sealed.vk"
        src.write_bytes(PLAIN)

        cp = run_cli(["seal", str(src), "-o", str(out), "--id", CFID], pass_pw=PW)
        assert cp.returncode == 0, cp.stderr.decode("utf-8", "replace")
        assert out.is_file()
        if os.name != "nt":
            assert (out.stat().st_mode & 0o777) == 0o600
        assert "secret" not in out.read_text(encoding="utf-8")
        ok("CLI seal: writes the ciphertext")

        cp2 = run_cli(["seal", str(src), "-o", str(out), "--id", CFID], pass_pw=PW)
        assert cp2.returncode != 0 and "already exists" in cp2.stderr.decode("utf-8", "replace")
        ok("CLI seal: refuses to overwrite an existing file")

        cp = run_cli(["unseal", str(out)], pass_pw=PW)
        assert cp.returncode == 0 and cp.stdout == PLAIN, cp.stderr.decode("utf-8", "replace")
        ok("CLI unseal: right password, stdout equals plaintext byte-for-byte")

        cp = run_cli(["unseal", str(out)], pass_pw="wrong password")
        assert cp.returncode == 2 and cp.stdout == b""
        ok("CLI unseal: wrong password exits with code 2 and no stdout")

        cp = run_cli(["info", str(out)])
        inf = json.loads(cp.stdout.decode("utf-8"))
        assert cp.returncode == 0 and inf["cred_id"] == CFID and "ct" not in inf
        ok("CLI info: header only, no ciphertext or plaintext")

        if os.name != "nt":
            cp = run_cli(["unseal", "-"], pass_pw=PW, stdin_bytes=out.read_bytes())
            assert cp.returncode == 0 and cp.stdout == PLAIN
            ok("CLI unseal -: reads ciphertext from stdin")

        assert src.read_bytes() == PLAIN
        assert sorted(p.name for p in td.iterdir()) == ["plain.json", "sealed.vk"]
        ok("source file untouched, no temp files left behind")

    print(f"\nAll passed: {len(PASSED)} checks")
    return 0


if __name__ == "__main__":
    sys.exit(main())
