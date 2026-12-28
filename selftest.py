#!/usr/bin/env python3
"""VaultKit self-test: python3 selftest.py (requires cryptography)."""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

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


def run_cli(args, pass_pw=None, stdin_bytes=None, values=None):
    """Run the CLI. Tests inject the hidden --pass-fd / --values-fd channels (never CLI flags in real use)."""
    full = [sys.executable, str(HERE / "vaultkit.py")]
    extra = []
    pass_fds = []
    fds_to_close = []
    input_bytes = stdin_bytes

    def _insert(extra_args):
        nonlocal full
        if "--" in args:
            i = args.index("--")
            full += list(args[:i]) + extra_args + list(args[i:])
        else:
            full += list(args) + extra_args

    if pass_pw is not None:
        if os.name == "nt":
            if stdin_bytes is not None or values is not None:
                raise RuntimeError("On Windows stdin cannot carry two test channels")
            extra += ["--pass-fd", "0"]
            input_bytes = (pass_pw + "\n").encode("utf-8")
        else:
            fd = _pipe_line(pass_pw)
            fds_to_close.append(fd)
            pass_fds.append(fd)
            extra += ["--pass-fd", str(fd)]
    if values is not None:
        if os.name == "nt":
            if pass_pw is not None or stdin_bytes is not None:
                raise RuntimeError("On Windows stdin cannot carry two test channels")
            extra += ["--values-fd", "0"]
            input_bytes = ("\n".join(values) + "\n").encode("utf-8")
        else:
            fd = _pipe_line("\n".join(values))
            fds_to_close.append(fd)
            pass_fds.append(fd)
            extra += ["--values-fd", str(fd)]
    _insert(extra)
    try:
        cp = subprocess.run(full, input=input_bytes, capture_output=True, pass_fds=tuple(pass_fds), timeout=60)
    finally:
        for fd in fds_to_close:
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

    print("== capture (dialog intake, no plaintext file) ==")
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        cap_out = td / "CRED-VKTEST-CAP.vk"
        answer = {"i": 0, "vals": ["demo-user", "VK-CAPTURE-SECRET-2026"]}
        orig_new, orig_ask = vk.gui_new_password, vk._tk_ask
        try:
            vk.gui_new_password = lambda cred_id: PW
            vk._tk_ask = lambda title, prompt, hidden=True: answer["vals"][answer.__setitem__("i", answer["i"] + 1) or answer["i"] - 1]
            ns = SimpleNamespace(id=CFID + "-CAP", out=str(cap_out), system="Example", kind="password",
                                 username=None, ask_username=True, url="https://example.invalid",
                                 scope=None, note=None, pass_fd=None, values_fd=None)
            import io, contextlib
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = vk.cmd_capture(ns)
            printed = buf.getvalue()
            assert rc == 0 and cap_out.is_file()
            assert "VK-CAPTURE-SECRET-2026" not in printed
            rec = json.loads(vk.decrypt_envelope(vk.parse_envelope(cap_out.read_text(encoding="utf-8")), PW))
            assert rec["cred_id"] == CFID + "-CAP" and rec["username"] == "demo-user"
            assert rec["secret"] == "VK-CAPTURE-SECRET-2026" and rec["kind"] == "password" and rec["system"] == "Example"
            if os.name != "nt":
                assert (cap_out.stat().st_mode & 0o777) == 0o600
            ok("capture: dialog values are sealed into a record; stdout has no secret; no plaintext file")

            expect_error("capture: refuses to overwrite an existing ciphertext", vk.VaultKitError,
                         lambda: vk.cmd_capture(ns))

            vk.gui_new_password = lambda cred_id: None
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
                rc = vk.cmd_capture(SimpleNamespace(**{**vars(ns), "out": str(td / "cancelled.vk")}))
            assert rc == 130 and not (td / "cancelled.vk").exists()
            ok("capture: cancelled master password returns 130 and writes nothing")

            print("== exec (secret injected via env only) ==")
            child = ("import os,sys; v=os.environ.get('VAULTKIT_SECRET'); "
                     "assert v and v not in ' '.join(sys.argv); "
                     "sys.exit(0 if v=='ONE-TIME-OTP-123456' else 9)")
            before = sorted(p.name for p in td.iterdir())
            cp = run_cli(["exec", "--label", "one-time verification code", "--", sys.executable, "-c", child],
                         values=["ONE-TIME-OTP-123456"])
            after = sorted(p.name for p in td.iterdir())
            assert cp.returncode == 0, cp.stderr.decode("utf-8", "replace")
            assert b"ONE-TIME-OTP" not in cp.stdout and b"ONE-TIME-OTP" not in cp.stderr
            assert before == after
            ok("exec (one-time): value reaches the child via env, not argv, not printed, not saved")

            cp = run_cli(["exec", "--label", "exit code test", "--", sys.executable, "-c", "import sys; sys.exit(7)"],
                         values=["does-not-matter"])
            assert cp.returncode == 7
            ok("exec: propagates the child exit code")

            child2 = ("import os,sys; "
                      "ok = os.environ.get('VK_SECRET')=='VK-CAPTURE-SECRET-2026' and os.environ.get('VK_USER')=='demo-user'; "
                      "print('user', os.environ.get('VK_USER')); sys.exit(0 if ok else 9)")
            cp = run_cli(["exec", "--label", "use stored credential", "--from", str(cap_out),
                          "--secret-env", "VK_SECRET", "--user-env", "VK_USER", "--", sys.executable, "-c", child2],
                         pass_pw=PW)
            assert cp.returncode == 0, cp.stderr.decode("utf-8", "replace")
            assert b"VK-CAPTURE-SECRET-2026" not in cp.stdout and b"VK-CAPTURE-SECRET-2026" not in cp.stderr
            ok("exec (--from): stored record is unlocked by dialog password and injected via env only")

            orig_ask = vk._tk_ask
            try:
                vk._tk_ask = lambda title, prompt, hidden=True: None
                rc = vk.cmd_exec(SimpleNamespace(label="cancelled one-time", from_file=None, ask_username=False,
                                                 secret_env="VAULTKIT_SECRET", user_env=None, pass_fd=None,
                                                 values_fd=None, command=["--", sys.executable, "-c", "print('NO')"]))
            finally:
                vk._tk_ask = orig_ask
            assert rc == 130
            ok("exec: cancelled dialog returns 130 and does not start the command")

            expect_error("exec: invalid --secret-env is rejected", vk.VaultKitError,
                         lambda: vk.cmd_exec(SimpleNamespace(label="bad env", from_file=None, ask_username=False,
                                                             secret_env="BAD-NAME", user_env=None, pass_fd=None,
                                                             values_fd=None, command=["--", "true"])))
        finally:
            vk.gui_new_password, vk._tk_ask = orig_new, orig_ask

    print("== macOS dialog cancel semantics (regression: macOS 27 may return 'Cancel' button without -128) ==")
    assert "button returned" in vk._OSA_ASK_HIDDEN and "button returned" in vk._OSA_ASK_VISIBLE
    ok("dialog scripts inspect 'button returned' as well as the legacy -128 error")

    class _CP:
        def __init__(self, out):
            self.returncode, self.stdout, self.stderr = 0, out, ""

    orig_sub = vk.subprocess.run
    try:
        vk.subprocess.run = lambda *a, **k: _CP("__VAULTKIT_CANCEL__\n")
        assert vk._osascript_ask("t", "p", True) is None
        vk.subprocess.run = lambda *a, **k: _CP("\n")
        assert vk._osascript_ask("t", "p", True) == ""
        vk.subprocess.run = lambda *a, **k: _CP("typed-value\n")
        assert vk._osascript_ask("t", "p", True) == "typed-value"
    finally:
        vk.subprocess.run = orig_sub
    ok("osascript wrapper: cancel sentinel -> None, empty OK -> '', typed value preserved")

    print(f"\nAll passed: {len(PASSED)} checks")
    return 0


if __name__ == "__main__":
    sys.exit(main())
