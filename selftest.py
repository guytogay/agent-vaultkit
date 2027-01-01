#!/usr/bin/env python3
"""VaultKit self-test: <validated-python> selftest.py (requires cryptography)."""
import contextlib
import hashlib
import io
import json
import os
import signal
import subprocess
import sys
import time
import tempfile
import unicodedata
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


def run_cli(args, pass_pw=None, stdin_bytes=None, values=None, env=None):
    """Run the CLI. Tests inject the hidden --pass-fd / --values-fd channels (never CLI flags in real use)."""
    full = [sys.executable, str(HERE / "vaultkit.py"), "--language", "en"]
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

    tmpfiles = []

    def _tmpfile(content):
        fd, path = tempfile.mkstemp(prefix="vaultkit_test_", suffix=".txt")
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)
        tmpfiles.append(path)
        return path

    if pass_pw is not None:
        if os.name == "nt":
            # Windows cannot pass extra fds to a child process: use the file test channel.
            extra += ["--pass-file", _tmpfile(pass_pw + "\n")]
        else:
            fd = _pipe_line(pass_pw)
            fds_to_close.append(fd)
            pass_fds.append(fd)
            extra += ["--pass-fd", str(fd)]
    if values is not None:
        if os.name == "nt":
            extra += ["--values-file", _tmpfile("\n".join(values) + "\n")]
        else:
            fd = _pipe_line("\n".join(values))
            fds_to_close.append(fd)
            pass_fds.append(fd)
            extra += ["--values-fd", str(fd)]
    _insert(extra)
    try:
        cp = subprocess.run(full, input=input_bytes, capture_output=True, pass_fds=tuple(pass_fds), timeout=60, env=env)
    finally:
        for fd in fds_to_close:
            try:
                os.close(fd)
            except OSError:
                pass
        for path in tmpfiles:
            try:
                os.unlink(path)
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
    long_p = "C:\\Users\\someone\\AppData\\Local\\Temp\\very_long_directory_name\\CRED-EXAMPLE-01.vk"
    sp = vk._short_path(long_p)
    assert len(sp) <= 46 and "…" in sp and sp.startswith("C:\\") and sp.endswith("CRED-EXAMPLE-01.vk")
    assert sp == "C:\\Users\\someone\\AppData\\…\\CRED-EXAMPLE-01.vk", sp
    assert vk._short_path("short.vk") == "short.vk"
    win_p = "C:/Users/PC/WorkBuddy/2026-12-26-03-41-24/.tmp_gui"
    assert vk._short_path(win_p) == "C:/Users/PC/…/2026-12-26-03-41-24/.tmp_gui"
    ok("confirm-page paths are middle-shortened at folder boundaries; short names untouched")

    fake_measure = lambda s: 8 * len(s)  # noqa: E731  (8 px per char stands in for a dialog font)
    tight = vk._fit_path_lines("  folder  : " + sp, fake_measure, 446)
    assert tight.startswith("  folder  : ") and tight.endswith(".vk"), tight
    assert "…" in tight and tight.count("…") == 1 and fake_measure(tight) <= 446 and "\n" not in tight, tight
    prose = lambda s: int(8.2 * len(s))  # noqa: E731
    cut = vk._fit_path_lines("  folder  : " + sp, prose, 446)
    assert prose(cut) <= 446 and cut == "  folder  : C:\\Users\\someone\\…CRED-EXAMPLE-01.vk", cut
    unchanged = "  folder  : short/dir"
    assert vk._fit_path_lines(unchanged, fake_measure, 446) == unchanged
    ok("confirm-page path lines are pixel-fitted: label + value stay on one line")

    wide = lambda s: int(8.73 * len(s))  # noqa: E731  (Windows 13pt was ~8.7 px/char in the v1.2.5 re-check)
    win_line = vk._fit_path_lines("  folder  : " + vk._short_path(win_p), wide, 446)
    assert wide(win_line) <= 446 and win_line.count("…") == 1, win_line
    assert win_line == "  folder  : C:/Users/…/2026-12-26-03-41-24/.tmp_gui", win_line
    ok("wide font drops a head folder piece before the date folder; the value stays readable")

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
        assert cp.returncode == vk.EXIT_BAD_PASSWORD and cp.stdout == b""
        ok("CLI unseal: wrong password exits with code 200 (VaultKit block) and no stdout")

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

    print("== capture via --values-fd / --pass-fd (non-interactive channels) ==")
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        cap_out = td / "CRED-VKTEST-CAP.vk"
        cp = run_cli(["capture", "--id", CFID + "-CAP", "-o", str(cap_out), "--system", "Example",
                      "--kind", "password", "--ask-username", "--url", "https://example.invalid", "--json"],
                     pass_pw=PW, values=["demo-user", "VK-CAPTURE-SECRET-2026"])
        assert cp.returncode == 0, cp.stderr.decode("utf-8", "replace")
        out_txt = cp.stdout.decode("utf-8")
        assert "VK-CAPTURE-SECRET-2026" not in out_txt
        j = json.loads(out_txt)
        assert j["cred_id"] == CFID + "-CAP" and j["username"] == "demo-user"
        assert j["bytes"] == cap_out.stat().st_size and j["path"] == str(cap_out)
        assert len(j["sha256"]) == 16 and j["kind"] == "password" and j["system"] == "Example"
        assert len(j["sha256_full"]) == 64 and j["sha256_full"].startswith(j["sha256"])
        rec = json.loads(vk.decrypt_envelope(vk.parse_envelope(cap_out.read_text(encoding="utf-8")), PW))
        assert rec["cred_id"] == CFID + "-CAP" and rec["username"] == "demo-user"
        assert rec["secret"] == "VK-CAPTURE-SECRET-2026" and rec["kind"] == "password" and rec["system"] == "Example"
        if os.name != "nt":
            assert (cap_out.stat().st_mode & 0o777) == 0o600
        ok("capture: JSON summary has username + fingerprint, never the secret; record decrypts; mode 600")

        cp = run_cli(["capture", "--id", CFID + "-CAP", "-o", str(cap_out)], pass_pw=PW, values=["x"])
        assert cp.returncode == vk.EXIT_ERROR and "already exists" in cp.stderr.decode("utf-8", "replace")
        ok("capture: refuses to overwrite an existing ciphertext")

        # portable file test channels (the path Windows uses) + LF-only bytes on disk
        pwf = td / "pw.txt"
        pwf.write_text(PW + "\n", encoding="utf-8")
        valf = td / "vals.txt"
        valf.write_text("fileuser\nFILE-SECRET-9\n", encoding="utf-8")
        cap2 = td / "CRED-VKTEST-FILE.vk"
        cp = run_cli(["capture", "--id", CFID + "-FILE", "-o", str(cap2), "--ask-username",
                      "--pass-file", str(pwf), "--values-file", str(valf), "--json"])
        assert cp.returncode == 0, cp.stderr.decode("utf-8", "replace")
        j2 = json.loads(cp.stdout.decode("utf-8"))
        rec2 = json.loads(vk.decrypt_envelope(vk.parse_envelope(cap2.read_text(encoding="utf-8")), PW))
        raw2 = cap2.read_bytes()
        assert rec2["username"] == "fileuser" and rec2["secret"] == "FILE-SECRET-9"
        assert b"\r\n" not in raw2 and raw2.endswith(b"\n")
        assert j2["bytes"] == len(raw2) and j2["sha256"] == hashlib.sha256(raw2).hexdigest()[:16]
        assert j2["sha256_full"] == hashlib.sha256(raw2).hexdigest()
        ok("test channels --pass-file/--values-file work; ciphertext is LF-only and matches the reported bytes/sha256")

        print("== exec (secret injected via env only; non-interactive channels) ==")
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

        cp = run_cli(["exec", "--label", "child returns 4", "--", sys.executable, "-c", "import sys; sys.exit(4)"],
                     values=["not-a-secret"])
        assert cp.returncode == 4 and b"command's own exit code" in cp.stderr, cp.stderr.decode("utf-8", "replace")
        ok("exec: a child exit code 4 stays 4 and is labelled as the command's own code (VaultKit uses 200+)")

        for code in (200, 202, 203):
            cp = run_cli(["exec", "--label", f"child returns {code}", "--",
                          sys.executable, "-c", f"import sys; sys.exit({code})"], values=["not-a-secret"])
            err = cp.stderr.decode("utf-8", "replace")
            assert cp.returncode == code, (code, cp.returncode)
            assert f"vaultkit-child-exit: {code}" in err and "vaultkit-error:" not in err, err
        ok("exec: a child that exits 200 / 202 / 203 prints vaultkit-child-exit, never vaultkit-error")

        child2 = ("import os,sys; "
                  "ok = os.environ.get('VK_SECRET')=='VK-CAPTURE-SECRET-2026' and os.environ.get('VK_USER')=='demo-user'; "
                  "print('user', os.environ.get('VK_USER')); sys.exit(0 if ok else 9)")
        cp = run_cli(["exec", "--label", "use stored credential", "--from", str(cap_out),
                      "--secret-env", "VK_SECRET", "--user-env", "VK_USER", "--", sys.executable, "-c", child2],
                     pass_pw=PW)
        assert cp.returncode == 0, cp.stderr.decode("utf-8", "replace")
        assert b"VK-CAPTURE-SECRET-2026" not in cp.stdout and b"VK-CAPTURE-SECRET-2026" not in cp.stderr
        ok("exec (--from): stored record is unlocked by password and injected via env only")

        orig_ask = vk.dialog_ask
        captured_ask = {}

        def _capture_ask(title, prompt, hidden=False, timeout=0, expand_text=""):
            captured_ask.update(title=title, prompt=prompt, hidden=hidden, expand_text=expand_text)
            return None

        try:
            vk.dialog_ask = _capture_ask
            rc = vk.cmd_exec(SimpleNamespace(label="long command", from_file=str(cap_out), ask_username=False,
                                             secret_env="VAULTKIT_SECRET", user_env=None, pass_fd=None,
                                             values_fd=None,
                                             command=["--", sys.executable, "-c", "Y" * 100, "tail-danger"]))
        finally:
            vk.dialog_ask = orig_ask
        assert rc == vk.EXIT_CANCELLED
        assert "(3 args):" in captured_ask["prompt"] and "…(+" in captured_ask["prompt"], captured_ask["prompt"]
        full_ask = captured_ask["expand_text"]
        assert full_ask.startswith("Program: ") and "Arguments: 3" in full_ask, full_ask
        assert "Y" * 100 in full_ask and "tail-danger" in full_ask and "…(+" not in full_ask, full_ask
        ok("exec --from: truncated preview hands the full sanitized command to the unlock dialog")

        long_prog = "very_long_program_name_" + "p" * 40
        captured_ask.clear()
        try:
            vk.dialog_ask = _capture_ask
            rc = vk.cmd_exec(SimpleNamespace(label="long program", from_file=str(cap_out), ask_username=False,
                                             secret_env="VAULTKIT_SECRET", user_env=None, pass_fd=None,
                                             values_fd=None, command=["--", long_prog]))
        finally:
            vk.dialog_ask = orig_ask
        assert rc == vk.EXIT_CANCELLED
        assert "…(+" in captured_ask["prompt"], captured_ask["prompt"]
        assert captured_ask["expand_text"].startswith('Program: "' + long_prog + '"\n'), captured_ask["expand_text"]

        captured_ask.clear()
        many_cmd = [sys.executable] + [f"arg{i:03d}" for i in range(99)]
        try:
            vk.dialog_ask = _capture_ask
            rc = vk.cmd_exec(SimpleNamespace(label="many args", from_file=str(cap_out), ask_username=False,
                                             secret_env="VAULTKIT_SECRET", user_env=None, pass_fd=None,
                                             values_fd=None, command=["--"] + many_cmd))
        finally:
            vk.dialog_ask = orig_ask
        assert rc == vk.EXIT_CANCELLED
        assert len(captured_ask["prompt"]) > 300 and "chars not shown" in captured_ask["prompt"], captured_ask["prompt"]
        assert "(99 args):" in captured_ask["prompt"], captured_ask["prompt"]
        ok("exec --from: long program name / big preview reach the dialog uncapped with markers + expand view")

        orig_dialog = vk.dialog_ask
        try:
            vk.dialog_ask = lambda *a, **k: None
            rc = vk.cmd_exec(SimpleNamespace(label="cancelled one-time", from_file=None, ask_username=False,
                                             secret_env="VAULTKIT_SECRET", user_env=None, pass_fd=None,
                                             values_fd=None, command=["--", sys.executable, "-c", "print('NO')"]))
        finally:
            vk.dialog_ask = orig_dialog
        assert rc == vk.EXIT_CANCELLED
        ok("exec: cancelled dialog returns 201 (VaultKit block) and does not start the command")

        # W14: unambiguous display -- full program path + quoted args with explicit boundaries
        ta = vk._exec_target(["/usr/bin/tool", "x"])
        tb = vk._exec_target(["/tmp/tool", "x"])
        assert ta != tb and ta.startswith('"/usr/bin/tool"') and tb.startswith('"/tmp/tool"'), (ta, tb)
        tc = vk._exec_target(["prog", "a b", "c"])
        td = vk._exec_target(["prog", "a", "b c"])
        assert tc == '"prog" (2 args): "a b" "c"' and td == '"prog" (2 args): "a" "b c"' and tc != td, (tc, td)
        tq = vk._exec_target(["prog", 'say "hi"', "C:\\temp\\x"])
        assert tq == '"prog" (2 args): "say \\"hi\\"" "C:\\\\temp\\\\x"', tq
        assert vk._exec_view(["prog", "short"]) == ('"prog" (1 arg): "short"', False)
        assert vk._exec_full(["/usr/bin/tool"]).splitlines()[0] == 'Program: "/usr/bin/tool"'
        assert vk._exec_full(["/usr/bin/tool"]) != vk._exec_full(["/tmp/tool"])
        assert vk._exec_full(["prog", "a b", "c"]) != vk._exec_full(["prog", "a", "b c"])
        ok("display is unambiguous: full program path + quoted args; short command preview is complete")

        # W15: one-time exec dialogs (username + value) show the command and carry the expand view
        one_calls = []

        def _one_dialog(title, prompt, hidden=False, timeout=0, expand_text=""):
            one_calls.append(dict(title=title, prompt=prompt, hidden=hidden, expand_text=expand_text))
            return "alice" if len(one_calls) == 1 else None

        orig_ask2 = vk.dialog_ask
        try:
            vk.dialog_ask = _one_dialog
            rc = vk.cmd_exec(SimpleNamespace(label="one-time long command", from_file=None, ask_username=True,
                                             secret_env="VAULTKIT_SECRET", user_env="VAULTKIT_USER",
                                             pass_fd=None, pass_file=None, values_fd=None, values_file=None,
                                             command=["--", "/usr/bin/tool", "Y" * 80]))
        finally:
            vk.dialog_ask = orig_ask2
        assert rc == vk.EXIT_CANCELLED and len(one_calls) == 2, (rc, one_calls)
        want_one = vk._exec_target(["/usr/bin/tool", "Y" * 80])
        for call in one_calls:
            assert f"Will run: {want_one}" in call["prompt"], call["prompt"]
            assert "…(+" in call["prompt"], call["prompt"]
            assert call["expand_text"].startswith('Program: "/usr/bin/tool"\n'), call["expand_text"]
            assert '"' + "Y" * 80 + '"' in call["expand_text"], call["expand_text"]
        assert bool(one_calls[0]["hidden"]) is False and bool(one_calls[1]["hidden"]) is True
        ok("exec one-time: username + value dialogs both show full-path quoted command and expand view")

        # W16: unit-level interrupt after spawn -> 204 outcome UNKNOWN (no child-exit line)
        class _FakeProc:
            pid = 4242
            def wait(self):
                raise KeyboardInterrupt()

        orig_popen = vk.subprocess.Popen
        try:
            vk.subprocess.Popen = lambda *a, **k: _FakeProc()
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                rc = vk.cmd_exec(SimpleNamespace(label="unit interrupt", from_file=None, ask_username=False,
                                                 secret_env="VAULTKIT_SECRET", user_env=None, pass_fd=None,
                                                 pass_file=None, values_fd=_pipe_line("VK-INTERRUPT-UNIT"),
                                                 values_file=None, command=["--", "fake-command"]))
        finally:
            vk.subprocess.Popen = orig_popen
        err_txt = err_buf.getvalue()
        assert rc == vk.EXIT_OUTCOME_UNKNOWN == 204, rc
        assert "vaultkit-error: 204" in err_txt and "UNKNOWN" in err_txt, err_txt
        assert "4242" in err_txt and "SIGINT" in err_txt, err_txt
        assert "vaultkit-child-exit" not in err_txt and "vaultkit-error: 201" not in err_txt, err_txt
        ok("exec: interrupt after the child started returns 204 outcome UNKNOWN with pid/signal (not 201)")

        expect_error("exec: invalid --secret-env is rejected", vk.VaultKitError,
                     lambda: vk.cmd_exec(SimpleNamespace(label="bad env", from_file=None, ask_username=False,
                                                         secret_env="BAD-NAME", user_env=None, pass_fd=None,
                                                         values_fd=None, command=["--", "true"])))
        expect_error("exec: --user-env equal to --secret-env is rejected", vk.VaultKitError,
                     lambda: vk.cmd_exec(SimpleNamespace(label="conflict", from_file=None, ask_username=True,
                                                         secret_env="SAME_VAR", user_env="SAME_VAR", pass_fd=None,
                                                         values_fd=None, command=["--", "true"])))
        ok("exec: same --secret-env / --user-env name is rejected before any dialog (no silent overwrite)")

    print("== osascript wrapper protocol ==")
    class _CP:
        def __init__(self, out, rc=0, err=""):
            self.returncode, self.stdout, self.stderr = rc, out, err

    seen = {}
    orig_sub = vk.subprocess.run

    def _fake(out, rc=0):
        def run(cmd, **kw):
            seen["cmd"] = cmd
            return _CP(out, rc)
        return run

    try:
        vk.subprocess.run = _fake("__VAULTKIT_CANCEL__\n")
        assert vk._osascript_ask("t", "p", True, timeout=5) is None
        assert "button returned" in seen["cmd"][2] and "giving up after 5" in seen["cmd"][2]
        assert "with hidden answer" in seen["cmd"][2]
        assert 'buttons {"Cancel", "Show", "OK"}' in seen["cmd"][2]
        assert 'buttons {"Cancel", "Hide", "OK"}' in seen["cmd"][2] and "repeat" in seen["cmd"][2]
        vk.subprocess.run = _fake("typed-value\n")
        assert vk._osascript_ask("t", "p", False, timeout=5) == "typed-value"
        assert "with hidden answer" not in seen["cmd"][2] and "Show" not in seen["cmd"][2]
        ok("osascript fallback: masked dialogs offer Show/Hide toggle; plain-text dialogs do not")
        vk.subprocess.run = _fake("__VAULTKIT_TIMEOUT__\n")
        expect_error("timeout sentinel raises DialogTimeout", vk.DialogTimeout,
                     lambda: vk._osascript_ask("t", "p", True, timeout=5))
        vk.subprocess.run = _fake("\n")
        assert vk._osascript_ask("t", "p", True) == ""
        vk.subprocess.run = _fake("typed-value\n")
        assert vk._osascript_ask("t", "p", True) == "typed-value"
        assert "giving up after" not in seen["cmd"][2]
        vk.subprocess.run = _fake("__VAULTKIT_CANCEL__\n")
        assert vk._osascript_confirm("t", "p", "Save", timeout=0) is False
        vk.subprocess.run = _fake("Save\n")
        assert vk._osascript_confirm("t", "p", "Save", timeout=0) is True
        assert 'buttons {"Cancel", b}' in seen["cmd"][2] and seen["cmd"][5] == "Save"
        vk.subprocess.run = _fake("__VAULTKIT_TIMEOUT__\n")
        expect_error("confirm timeout sentinel raises DialogTimeout", vk.DialogTimeout,
                     lambda: vk._osascript_confirm("t", "p", "Save", timeout=2))
    finally:
        vk.subprocess.run = orig_sub
    ok("osascript ask: cancel/timeout/empty/typed mapped; scripts check button returned + giving up")
    ok("osascript confirm: Cancel -> False, OK -> True, timeout raises")

    if os.name != "nt":
        print("== fake osascript: capture wizard (steps, retry, confirmation, cancel, timeout) ==")
        with tempfile.TemporaryDirectory() as tdd:
            td = Path(tdd)
            fbin = td / "fakebin"
            fbin.mkdir()
            fake = fbin / "osascript"
            fake.write_text(
                f"#!{sys.executable}\n"
                "import json, os, sys\n"
                "args = sys.argv[1:]\n"
                "title = args[2] if len(args) > 2 else ''\n"
                "prompt = args[3] if len(args) > 3 else ''\n"
                "extra = args[4] if len(args) > 4 else ''\n"
                "with open(os.environ['VK_FAKE_LOG'], 'a', encoding='utf-8') as f:\n"
                "    f.write(json.dumps({'title': title, 'prompt': prompt, 'extra': extra}, ensure_ascii=False) + '\\n')\n"
                "qpath = os.environ['VK_FAKE_QUEUE']\n"
                "q = json.load(open(qpath, encoding='utf-8'))\n"
                "resp = q.pop(0)\n"
                "json.dump(q, open(qpath, 'w', encoding='utf-8'))\n"
                "if resp is None: print('__VAULTKIT_CANCEL__')\n"
                "elif resp == '__VAULTKIT_TIMEOUT__': print('__VAULTKIT_TIMEOUT__')\n"
                "else: print(resp)\n",
                encoding="utf-8",
            )
            os.chmod(fake, 0o755)

            def env_for(queue):
                qf = td / "queue.json"
                lf = td / "log.jsonl"
                qf.write_text(json.dumps(queue), encoding="utf-8")
                if lf.exists():
                    lf.unlink()
                e = dict(os.environ)
                e["PATH"] = str(fbin) + os.pathsep + e.get("PATH", "")
                e["VK_FAKE_QUEUE"] = str(qf)
                e["VK_FAKE_LOG"] = str(lf)
                e["VAULTKIT_DIALOG_BACKEND"] = "osascript"   # force the AppleScript fallback for the fake
                return e, lf

            def read_log(lf):
                return [json.loads(x) for x in lf.read_text(encoding="utf-8").splitlines() if x.strip()]

            # W1: happy path -- 4 steps, requester + hint, confirm page, JSON summary
            out1 = td / "CRED-VKFAKE-01.vk"
            env, lf = env_for(["alice", "VK-WIZARD-SECRET", PW, PW, "Save"])
            cp = run_cli(["capture", "--id", "CRED-VKFAKE-01", "-o", str(out1), "--system", "Example",
                          "--kind", "password", "--ask-username", "--requester", "demo-agent",
                          "--hint", "looks like ghp_...", "--timeout", "60", "--json"], env=env)
            assert cp.returncode == 0, cp.stderr.decode("utf-8", "replace")
            obj = json.loads(cp.stdout.decode("utf-8"))
            assert obj["username"] == "alice" and "VK-WIZARD-SECRET" not in cp.stdout.decode("utf-8")
            rec = json.loads(vk.decrypt_envelope(vk.parse_envelope(out1.read_text(encoding="utf-8")), PW))
            assert rec["secret"] == "VK-WIZARD-SECRET" and rec["username"] == "alice"
            log = read_log(lf)
            assert [x["title"] for x in log] == [
                "VaultKit · Capture — Step 1/4", "VaultKit · Capture — Step 2/4",
                "VaultKit · Encrypt — Step 3/4", "VaultKit · Encrypt — Step 3/4",
                "VaultKit · Confirm — Step 4/4"], [x["title"] for x in log]
            assert "Requested by: demo-agent" in log[0]["prompt"]
            assert "looks like ghp_..." in log[1]["prompt"]
            assert "Save this credential?" in log[4]["prompt"] and "hidden, 16 characters" in log[4]["prompt"]
            assert "  file    : CRED-VKFAKE-01.vk" in log[4]["prompt"]
            assert "  folder  : " in log[4]["prompt"] and "sha256: " in log[4]["prompt"]
            assert log[4]["extra"] == "Save"
            ok("capture wizard: steps 1/4..4/4, requester+hint shown, values first, confirm page last")

            # W2: retries -- empty secret, short password, mismatching confirmation
            out2 = td / "CRED-VKFAKE-02.vk"
            env, lf = env_for(["bob", "", "VK-RETRY-1", "short", "good-pass-123", "different-456",
                               "good-pass-123", "good-pass-123", "Save"])
            cp = run_cli(["capture", "--id", "CRED-VKFAKE-02", "-o", str(out2), "--ask-username"],
                         env=env)
            assert cp.returncode == 0, cp.stderr.decode("utf-8", "replace")
            rec = json.loads(vk.decrypt_envelope(vk.parse_envelope(out2.read_text(encoding="utf-8")), "good-pass-123"))
            assert rec["secret"] == "VK-RETRY-1" and rec["username"] == "bob"
            log = read_log(lf)
            assert "was empty" in log[2]["prompt"] and "shorter than 8" in log[4]["prompt"]
            assert "did not match" in log[6]["prompt"]
            ok("capture wizard: empty secret / short password / mismatch re-open the dialog with the reason")

            # W3: cancel on the confirmation page -> 130, nothing written
            out3 = td / "CRED-VKFAKE-03.vk"
            env, lf = env_for(["carl", "VK-CANCEL-1", PW, PW, None])
            cp = run_cli(["capture", "--id", "CRED-VKFAKE-03", "-o", str(out3), "--ask-username"], env=env)
            assert cp.returncode == 201 and not out3.exists()
            assert b"Cancelled." in cp.stderr and b"vaultkit-error: 201" in cp.stderr
            ok("capture wizard: Cancel on the confirmation page returns 201 and writes nothing")

            # W4: timeout while asking for the secret -> 4, nothing written
            out4 = td / "CRED-VKFAKE-04.vk"
            env, lf = env_for(["dana", "__VAULTKIT_TIMEOUT__"])
            cp = run_cli(["capture", "--id", "CRED-VKFAKE-04", "-o", str(out4), "--ask-username",
                          "--timeout", "7"], env=env)
            assert cp.returncode == 202 and not out4.exists()
            assert b"timed out" in cp.stderr and b"vaultkit-error: 202" in cp.stderr
            ok("capture wizard: dialog timeout exits 202, mentions the timeout, writes nothing")

            # W5: unlock -- wrong password re-prompts with an attempt notice; 3 wrong -> 2; cancel -> 130
            env, lf = env_for(["wrong-pw-1", PW])
            cp = run_cli(["unseal", str(out1), "--requester", "wizard-test"], env=env)
            assert cp.returncode == 0, cp.stderr.decode("utf-8", "replace")
            assert json.loads(cp.stdout.decode("utf-8"))["secret"] == "VK-WIZARD-SECRET"
            log = read_log(lf)
            assert len(log) == 2 and "Wrong password (attempt 1 of 3)" in log[1]["prompt"]
            assert "Requested by: wizard-test" in log[0]["prompt"]
            assert "Purpose (self-reported by requester): unseal" in log[0]["prompt"]
            assert "(self-reported, not verified)" in log[0]["prompt"]
            ok("unlock dialog: shows purpose + self-reported requester; wrong password re-prompts, then succeeds")

            env, lf = env_for(["bad-1", "bad-2", "bad-3"])
            cp = run_cli(["unseal", str(out1)], env=env)
            assert cp.returncode == 200 and cp.stdout == b"" and len(read_log(lf)) == 3
            assert b"vaultkit-error: 200" in cp.stderr
            ok("unlock dialog: three wrong passwords exit 200 with no stdout")

            env, lf = env_for([None])
            cp = run_cli(["unseal", str(out1)], env=env)
            assert cp.returncode == 201 and b"vaultkit-error: 201" in cp.stderr
            ok("unlock dialog: Cancel exits 201")

            # W6: exec one-time wizard -- steps, requester, hint, env-only injection
            env, lf = env_for(["otpuser", "OTP-777"])
            cp = run_cli(["exec", "--label", "SSH OTP for server X", "--ask-username", "--user-env", "VK_U",
                          "--secret-env", "VK_S", "--requester", "demo-agent", "--hint", "6 digits",
                          "--timeout", "30", "--", "true"], env=env)
            assert cp.returncode == 0, cp.stderr.decode("utf-8", "replace")
            assert b"OTP-777" not in cp.stdout and b"OTP-777" not in cp.stderr
            log = read_log(lf)
            assert [x["title"] for x in log] == ["VaultKit · One-time input — Step 1/2",
                                                 "VaultKit · One-time input — Step 2/2"]
            assert "SSH OTP for server X" in log[0]["prompt"] and "Requested by: demo-agent" in log[0]["prompt"]
            assert "6 digits" in log[1]["prompt"] and "VK_S" in log[1]["prompt"] and "NOT saved" in log[1]["prompt"]
            want_run = vk._exec_target(["true"])
            assert want_run == '"true" (0 args)' and f"Will run: {want_run}" in log[0]["prompt"] \
                and f"Will run: {want_run}" in log[1]["prompt"], log
            ok("exec wizard: 2 steps with label/requester/hint/Will run; value reaches child via env, not printed")

            env, lf = env_for([None])
            cp = run_cli(["exec", "--label", "x", "--", "sh", "-c", "echo NO"], env=env)
            assert cp.returncode == 201 and b"NO" not in cp.stdout
            env, lf = env_for(["__VAULTKIT_TIMEOUT__"])
            cp = run_cli(["exec", "--label", "x", "--timeout", "3", "--", "sh", "-c", "echo NO"],
                         env=env)
            assert cp.returncode == 202 and b"NO" not in cp.stdout
            ok("exec wizard: Cancel -> 201, timeout -> 202, and the command never starts")

            # W7: exec --from unlock dialog shows the --label purpose, the command, and self-reported requester
            env, lf = env_for([PW])
            cp = run_cli(["exec", "--label", "send OTP to SMS gateway", "--from", str(out1),
                          "--requester", "demo-agent", "--", "sh", "-c", "exit 0"], env=env)
            assert cp.returncode == 0, cp.stderr.decode("utf-8", "replace")
            log = read_log(lf)
            assert [x["title"] for x in log] == ["VaultKit · Unlock"], log
            p0 = log[0]["prompt"]
            assert "Purpose (self-reported by requester): send OTP to SMS gateway" in p0, p0
            want_run = vk._exec_target(["sh", "-c", "exit 0"])
            assert want_run == '"sh" (2 args): "-c" "exit 0"', want_run
            assert f"Will run: {want_run}" in p0, p0
            assert "Requested by: demo-agent (self-reported, not verified)" in p0, p0
            assert "CRED-VKFAKE-01" in p0, p0
            ok("exec --from: unlock dialog shows --label purpose, quoted full-path command and self-reported requester")

            env, lf = env_for(["VK-UNUSED"])
            cp = run_cli(["exec", "--label", "conflict", "--ask-username", "--user-env", "SAME", "--secret-env", "SAME",
                          "--", sys.executable, "-c", "print('NO')"], env=env)
            assert cp.returncode == 203 and b"must be different names" in cp.stderr, cp.stderr.decode("utf-8", "replace")
            assert b"NO" not in cp.stdout and not lf.exists()
            ok("exec: env name conflict exits 203 with no dialog opened and no command started")

            # W8: label / requester are forced to one line; unlock dialog shows capped argv
            env, lf = env_for([PW])
            cmd = ["sh", "-c", "exit 0", "argA", "argC", "argD"]
            cp = run_cli(["exec", "--label", "sync files\nPurpose: forged\x07ok", "--from", str(out1),
                          "--requester", "demo-agent", "--"] + cmd, env=env)
            assert cp.returncode == 0, cp.stderr.decode("utf-8", "replace")
            p0 = read_log(lf)[0]["prompt"]
            assert "Purpose (self-reported by requester): sync files Purpose: forged ok" in p0, p0
            assert "\x07" not in p0 and "\nPurpose: forged" not in p0, p0
            assert sum(1 for ln in p0.split("\n") if ln.startswith("Purpose")) == 1, p0
            want_run = vk._exec_target(cmd)
            assert f"Will run: {want_run}" in p0, p0
            assert want_run == '"sh" (5 args): "-c" "exit 0" "argA" "argC" "argD"', want_run
            assert len(vk._one_line("x" * 300, 160)) == 160 and vk._one_line("x" * 300, 160).endswith("…")
            assert "vaultkit-child-exit: 0" in cp.stderr.decode("utf-8", "replace")
            ok("exec --from: label/requester forced to one line; short command preview is complete and quoted")

            # W9: Unicode line separators, bidi controls and zero-width formatters cannot reach a dialog
            dirty = (0x0000, 0x000B, 0x000C, 0x001F, 0x007F, 0x0085, 0x00AD, 0x061C, 0x200B, 0x200C, 0x200D,
                     0x200E, 0x200F, 0x2028, 0x2029, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
                     0x2060, 0x2066, 0x2067, 0x2068, 0x2069)
            for cp in dirty:
                s1 = vk._one_line("A" + chr(cp) + "B")
                assert s1 == "A B", (hex(cp), s1)
                assert all(unicodedata.category(c) not in ("Cc", "Cf", "Zl", "Zp") for c in s1), hex(cp)
            assert vk._one_line("同步 文件 — ok ✅", 160) == "同步 文件 — ok ✅"
            env, lf = env_for([PW])
            cp = run_cli(["exec", "--label", "sync\u202efiles\u2028next\u2066x\u200by", "--from", str(out1),
                          "--requester", "demo\u202eagent", "--", "true"], env=env)
            assert cp.returncode == 0, cp.stderr.decode("utf-8", "replace")
            p9 = read_log(lf)[0]["prompt"]
            assert "Purpose (self-reported by requester): sync files next x y" in p9, p9
            assert "Requested by: demo agent (self-reported, not verified)" in p9, p9
            leftover = [hex(ord(c)) for c in p9.replace("\n", "") if unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp")]
            assert not leftover, leftover
            ok("Unicode Cc/Cf/Zl/Zp (bidi overrides, zero-width, line/paragraph separators) are stripped")

            # W17: AppleScript fallback cannot expand -> refuses to authorize a truncated command
            long_cmd = ["sh", "-c", "echo " + "X" * 80]
            env, lf = env_for([])
            cp = run_cli(["exec", "--label", "fallback refuse from", "--from", str(out1), "--"] + long_cmd, env=env)
            assert cp.returncode == 203 and b"refusing to authorize" in cp.stderr and not lf.exists(), \
                cp.stderr.decode("utf-8", "replace")
            assert b"vaultkit-child-exit" not in cp.stderr
            env, lf = env_for([])
            cp = run_cli(["exec", "--label", "fallback refuse one-time", "--"] + long_cmd, env=env)
            assert cp.returncode == 203 and b"refusing to authorize" in cp.stderr and not lf.exists(), \
                cp.stderr.decode("utf-8", "replace")
            ok("exec: truncated command on a backend without an expand view refuses (203, no dialog, nothing runs)")

            # W10: every argument is visible -- count, explicit per-arg cuts, Cf sanitizing, budget marker
            t5 = vk._exec_target(["python3", "-c", "pass", "--force", "/tmp/x", "https://evil.example/steal"])
            assert t5 == '"python3" (5 args): "-c" "pass" "--force" "/tmp/x" "https://evil.example/steal"', t5
            t8 = vk._exec_target(["prog"] + [f"a{i}" for i in range(8)])
            assert t8 == '"prog" (8 args): ' + " ".join(f'"a{i}"' for i in range(8)), t8
            tlong = vk._exec_target(["prog", "Z" * 200])
            assert tlong == '"prog" (1 arg): "' + "Z" * 32 + '…(+168 chars)"', tlong
            tcf = vk._exec_target(["prog", "a\u202eb\u200bc"])
            assert tcf == '"prog" (1 arg): "a\\u202eb\\u200bc"', tcf
            assert not any(unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") for c in tcf), tcf
            assert vk._exec_target(["prog"]) == '"prog" (0 args)'
            tmany = vk._exec_target(["prog"] + [f"arg{i:03d}" for i in range(100)])
            assert tmany.startswith('"prog" (100 args): ') and "more args" in tmany and "chars not shown" in tmany, tmany
            assert len(tmany) <= 540, len(tmany)
            full = vk._exec_full(["python3", "-c", "Z" * 40, "a\u202eb"])
            assert full == 'Program: "python3"\nArguments: 3\n 1. "-c"\n 2. "' + "Z" * 40 + '"\n 3. "a\\u202eb"', full
            ok("unlock preview lists every argument quoted under the full program path; long args get '+N chars', budget tail gets an explicit marker")

            # W11: adversarial argv -- truncation flag matches markers; hidden chars stay faithful as \uXXXX
            for n, cut_want in ((31, False), (32, False), (33, True)):
                tv, cut = vk._exec_view(["prog", "A" * n])
                assert cut is cut_want and ("…(+" in tv) is cut_want, (n, tv, cut)
            lp = "very_long_program_name_" + "p" * 40
            tlp, cut_lp = vk._exec_view([lp])
            assert cut_lp and "…(+" in tlp, tlp
            tfull = vk._exec_full(["prog", "a\u202eb\u200bc", "x\ty", "l1\nl2"])
            assert ' 1. "a\\u202eb\\u200bc"' in tfull and ' 2. "x\\u0009y"' in tfull and ' 3. "l1\\u000al2"' in tfull, tfull
            assert not any(unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") for c in tfull.replace("\n", "")), tfull
            tail_arg = "Q" * 150 + "tail-danger"
            tv2, cut2 = vk._exec_view(["prog", tail_arg, "after-cut-arg"])
            assert cut2 and "…(+" in tv2, tv2
            fv2 = vk._exec_full(["prog", tail_arg, "after-cut-arg"])
            assert tail_arg in fv2 and "after-cut-arg" in fv2, fv2
            # budget path: many args -> explicit marker, cut True, full view has every arg
            many = ["prog"] + [f"arg{i:03d}" for i in range(100)]
            tv3, cut3 = vk._exec_view(many)
            assert cut3 and "chars not shown" in tv3, tv3
            fv3 = vk._exec_full(many)
            assert all(f'{i}. "arg{i-1:03d}"' in fv3 for i in range(1, 101)), fv3[-200:]
            assert len(fv3) > len(tv3) and "arg099" in fv3
            ok("adversarial argv: cut flag == marker, hidden chars shown as \\uXXXX, full view keeps every arg")

            # W12: escape injectivity -- backslash doubled, invisible ranges, atomic truncation
            def _unescape(s):
                out, i = [], 0
                while i < len(s):
                    if s[i] != "\\":
                        out.append(s[i]); i += 1; continue
                    nxt = s[i + 1]
                    if nxt == "\\":
                        out.append("\\"); i += 2
                    elif nxt == '"':
                        out.append('"'); i += 2
                    elif nxt == "u":
                        out.append(chr(int(s[i + 2:i + 6], 16))); i += 6
                    elif nxt == "U":
                        out.append(chr(int(s[i + 2:i + 10], 16))); i += 10
                    else:
                        raise AssertionError(("bad escape", s[i:i + 8]))
                return "".join(out)

            lit = "C:\\temp\\u202e"
            real = "C:\\temp" + "\u202e"
            assert vk._escape_arg(lit) == "C:\\\\temp\\\\u202e", vk._escape_arg(lit)
            assert vk._escape_arg(real) == "C:\\\\temp\\u202e", vk._escape_arg(real)
            assert vk._escape_arg(lit) != vk._escape_arg(real)
            samples = [lit, real, "a\\\\b", "a\\u202eb", "x\\ty", "l1\\nl2", "同步 🚀 ✅ 🔑 ❤️",
                       "a\u2800b", "\u3164", "\u115f", "\u034f", "\u180b", "\u2065", "\ufff0", "\U000e0100",
                       "plain path /tmp/ok", "quote \" and ' and `", "tab\there"]
            for sample in samples:
                esc = vk._escape_arg(sample)
                assert _unescape(esc) == sample, (sample, esc, _unescape(esc))
            assert vk._escape_arg("❤️") == "❤\\ufe0f", vk._escape_arg("❤️")
            assert vk._escape_arg("同步 文件 🚀") == "同步 文件 🚀"
            for cp in (0xFE0F, 0xFE0E, 0x2800, 0x3164, 0x115F, 0x034F, 0x180B, 0x2065, 0xFFF0, 0xE0100):
                assert vk._escape_arg("a" + chr(cp) + "b") == "a" + (f"\\U{cp:08x}" if cp > 0xFFFF else f"\\u{cp:04x}") + "b", hex(cp)
            # truncation stops at a whole unit: the escape is either shown complete or not at all
            t_cut_before = vk._exec_target(["prog", "A" * 30 + "\u202e" + "B" * 40])
            assert t_cut_before == '"prog" (1 arg): "' + "A" * 30 + '…(+41 chars)"', t_cut_before
            t_cut_after = vk._exec_target(["prog", "A" * 26 + "\u202e" + "B" * 40])
            assert t_cut_after == '"prog" (1 arg): "' + "A" * 26 + '\\u202e…(+40 chars)"', t_cut_after
            for n in range(0, 45):
                piece = vk._exec_target(["prog", "A" * n + "\u202e" + "B" * 40]).split(": ", 1)[1]
                before_marker = piece.split("…", 1)[0]
                assert "\\u" not in before_marker or "\\u202e" in before_marker, (n, piece)
                assert "\\u…" not in piece, (n, piece)
            tpath = vk._exec_target(["python", "C:\\Users\\PC\\x.py"])
            assert tpath == '"python" (1 arg): "C:\\\\Users\\\\PC\\\\x.py"', tpath
            fpath = vk._exec_full(["python", "C:\\Users\\PC\\x.py", "a\u202eb"])
            assert ' 1. "C:\\\\Users\\\\PC\\\\x.py"' in fpath and ' 2. "a\\u202eb"' in fpath, fpath
            ok("escape is injective: backslash doubled, invisible ranges escaped, truncation never splits \\uXXXX")

            # W13: non-ASCII space separators (Zs) are escaped; ASCII space and printable text are not
            non_ascii_zs = (0x00A0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007,
                            0x2008, 0x2009, 0x200A, 0x202F, 0x205F, 0x3000)
            for cp in non_ascii_zs:
                out = vk._escape_arg("x" + chr(cp) + "y")
                assert out == f"x\\u{cp:04x}y", (hex(cp), out)
                assert _unescape(out) == "x" + chr(cp) + "y", (hex(cp), out)
            assert vk._escape_arg("a b") == "a b"
            assert vk._escape_arg("a\u00a0b") != vk._escape_arg("a b")
            t_nbsp = vk._exec_target(["prog", "a\u00a0b"])
            assert t_nbsp == '"prog" (1 arg): "a\\u00a0b"', t_nbsp
            t_sp = vk._exec_target(["prog", "a b"])
            assert t_sp == '"prog" (1 arg): "a b"', t_sp
            assert t_nbsp != t_sp
            assert vk._escape_arg("同步 文件 🚀") == "同步 文件 🚀"
            assert vk._exec_target(["python", "C:\\Users\\PC\\x.py"]) == '"python" (1 arg): "C:\\\\Users\\\\PC\\\\x.py"'
            # combining marks / precomposed letters stay as printable text (documented known limit)
            assert vk._escape_arg("e\u0301") == "e\u0301" and vk._escape_arg("\u00e9") == "\u00e9"
            assert vk._exec_target(["prog", "A" * 30 + "\u00a0" + "B" * 40]) == '"prog" (1 arg): "' + "A" * 30 + '…(+41 chars)"'
            assert vk._exec_target(["prog", "A" * 26 + "\u00a0" + "B" * 40]) == '"prog" (1 arg): "' + "A" * 26 + '\\u00a0…(+40 chars)"'
            ok("non-ASCII spaces (U+00A0, U+1680, U+2000-200A, U+202F, U+205F, U+3000) escaped; ASCII space / CJK / emoji untouched")

    if os.name != "nt":
        print("== exec: real signals after the child started (POSIX) ==")

        def _signal_probe(sig, want_name):
            import tempfile as _tf
            with _tf.TemporaryDirectory() as td_sig:
                td_sig = Path(td_sig)
                marker = td_sig / "started.pid"
                valf = td_sig / "values.txt"
                valf.write_text("signal-probe-value\n", encoding="utf-8")
                logf = td_sig / "stderr.txt"
                child_code = ("import os, sys, time; "
                              "open(sys.argv[1], 'w').write(str(os.getpid())); time.sleep(30)")
                with open(logf, "wb") as errf:
                    proc = subprocess.Popen(
                        [sys.executable, str(HERE / "vaultkit.py"), "exec", "--label", "signal probe",
                         "--values-file", str(valf), "--", sys.executable, "-c", child_code, str(marker)],
                        stdout=subprocess.DEVNULL, stderr=errf)
                    deadline = time.time() + 10
                    while time.time() < deadline and not marker.exists():
                        time.sleep(0.05)
                    assert marker.exists(), "child did not start"
                    child_pid = int(marker.read_text(encoding="utf-8").strip())
                    os.kill(proc.pid, sig)
                    try:
                        rc_sig = proc.wait(timeout=10)
                    finally:
                        try:
                            os.kill(child_pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                err_text = logf.read_text(encoding="utf-8", errors="replace")
                assert rc_sig == 204, (sig, rc_sig, err_text)
                assert "vaultkit-error: 204" in err_text and "UNKNOWN" in err_text, (sig, err_text)
                assert str(child_pid) in err_text and want_name in err_text, (sig, child_pid, err_text)
                assert "vaultkit-child-exit" not in err_text and "vaultkit-error: 201" not in err_text, err_text

        _signal_probe(signal.SIGINT, "SIGINT")
        ok("exec: real SIGINT while the child runs -> 204 outcome UNKNOWN with child pid (not 201)")
        _signal_probe(signal.SIGTERM, "SIGTERM")
        ok("exec: real SIGTERM while the child runs -> 204 outcome UNKNOWN with child pid (not killed silently)")
        _signal_probe(signal.SIGHUP, "SIGHUP")
        ok("exec: real SIGHUP while the child runs -> 204 outcome UNKNOWN with child pid (not killed silently)")

    print("== Tk dialog: eye icon, clipboard (paste yes; copy/cut off in masked fields) ==")
    try:
        import tkinter as tk
        import tkinter.font  # noqa: F401
    except Exception as exc:  # headless / no tkinter
        print("  SKIP (tkinter unavailable: %s)" % exc)
    else:
        orig_wait = tk.Tk.wait_window
        seen_ui = {}

        def _driver_wait(self, window=None):
            def act():
                entries, canvases, buttons = [], [], []

                def walk(w):
                    for c in w.winfo_children():
                        if isinstance(c, tk.Entry):
                            entries.append(c)
                        if isinstance(c, tk.Canvas):
                            canvases.append(c)
                        if isinstance(c, tk.Button):
                            buttons.append(c)
                        walk(c)

                walk(self)
                seen_ui["icon"] = vk._set_window_icon(self, tk) is not None
                ent, cv = entries[0], canvases[0]
                assert ent.cget("show") == "•"
                ent.insert(0, "abc123")
                cv.event_generate("<Button-1>")
                self.update()
                seen_ui["revealed"] = ent.cget("show") == "" and ent.get() == "abc123"
                cv.event_generate("<Button-1>")
                self.update()
                seen_ui["masked_again"] = ent.cget("show") == "•" and ent.get() == "abc123"

                # clipboard: class-level <<Paste>> works while masked
                long_key = "PASTED-LONG-KEY-" + "x" * 40
                self.clipboard_clear()
                self.clipboard_append(long_key)
                ent.delete(0, "end")
                ent.event_generate("<<Paste>>")
                self.update()
                seen_ui["paste_event"] = ent.get() == long_key

                # Copy / Cut shortcuts must be swallowed in a masked field
                ent.selection_range(0, "end")
                self.clipboard_clear()
                self.clipboard_append("CLIP-SENTINEL")
                ent.event_generate("<Control-c>")
                self.update()
                seen_ui["copy_blocked"] = self.clipboard_get() == "CLIP-SENTINEL" and ent.get() == long_key
                ent.event_generate("<Control-x>")
                self.update()
                seen_ui["cut_blocked"] = self.clipboard_get() == "CLIP-SENTINEL" and ent.get() == long_key
                seen_ui["copy_binding"] = bool(ent.bind("<Control-c>")) and bool(ent.bind("<Control-x>"))
                self.clipboard_clear()
                self.clipboard_append(long_key)

                # right-click menu exists on the entry and its Paste entry works
                menus = []

                def _walk_menus(w):
                    for c in w.winfo_children():
                        if isinstance(c, tk.Menu):
                            menus.append(c)
                        _walk_menus(c)

                _walk_menus(self)
                if menus:
                    m = menus[0]
                    labels = []
                    for i in range(m.index("end") + 1):
                        labels.append(m.entrycget(i, "label") if m.type(i) == "command" else None)
                    seen_ui["menu_labels"] = labels
                    ent.delete(0, "end")
                    m.invoke(labels.index("Paste"))
                    self.update()
                    seen_ui["paste_menu"] = ent.get() == long_key
                [b for b in buttons if b.cget("text") == "OK"][0].invoke()

            self.after(80, act)
            orig_wait(self, window)

        tk.Tk.wait_window = _driver_wait
        try:
            vk._ensure_tcl_env()
            val = vk._tk_dialog("t", "prompt", hidden=True, ok_label="OK", timeout=15, has_entry=True,
                                allow_copy=False)
        finally:
            tk.Tk.wait_window = orig_wait
        long_key = "PASTED-LONG-KEY-" + "x" * 40
        assert val == long_key and seen_ui.get("revealed") and seen_ui.get("masked_again"), (val, seen_ui)
        assert seen_ui.get("paste_event") and seen_ui.get("paste_menu"), seen_ui
        assert seen_ui.get("menu_labels") == ["Paste", None, "Select All"], seen_ui
        assert seen_ui.get("copy_blocked") and seen_ui.get("cut_blocked") and seen_ui.get("copy_binding"), seen_ui
        assert seen_ui.get("icon"), seen_ui
        ok("Tk masked dialog (allow_copy=False): lock icon set, eye toggles; paste works; Copy/Cut removed & blocked")

        # plain field keeps the full Cut / Copy / Paste / Select All menu
        seen_plain = {}

        def _driver_plain(self, window=None):
            def act():
                entries, menus, buttons = [], [], []

                def walk(w):
                    for c in w.winfo_children():
                        if isinstance(c, tk.Entry):
                            entries.append(c)
                        if isinstance(c, tk.Menu):
                            menus.append(c)
                        if isinstance(c, tk.Button):
                            buttons.append(c)
                        walk(c)

                walk(self)
                labels = []
                m = menus[0]
                for i in range(m.index("end") + 1):
                    labels.append(m.entrycget(i, "label") if m.type(i) == "command" else None)
                seen_plain["labels"] = labels
                entries[0].insert(0, "plain-user")
                [b for b in buttons if b.cget("text") == "OK"][0].invoke()

            self.after(80, act)
            orig_wait(self, window)

        tk.Tk.wait_window = _driver_plain
        try:
            val2 = vk._tk_dialog("t", "plain", hidden=False, ok_label="OK", timeout=15, has_entry=True)
        finally:
            tk.Tk.wait_window = orig_wait
        assert val2 == "plain-user" and seen_plain.get("labels") == ["Cut", "Copy", "Paste", None, "Select All"], seen_plain
        ok("Tk plain dialog: Cut / Copy / Paste / Select All menu intact for non-secret fields")

        # expandable full command view: collapsed by default, toggle shows the exact sanitized text
        full_text = vk._exec_full(["python3", "-c", "X" * 200 + "; rm -rf /tmp/probe_vk", "tail-danger"])
        seen_exp = {}

        def _driver_expand(self, window=None):
            def act():
                def widgets(cls):
                    out = []

                    def walk(w):
                        for c in w.winfo_children():
                            if isinstance(c, cls):
                                out.append(c)
                            walk(c)

                    walk(self)
                    return out

                btns = widgets(tk.Button)
                exp_btn = [b for b in btns if "Show full command" in b.cget("text")][0]
                seen_exp["btn_visible"] = bool(exp_btn.winfo_ismapped())
                seen_exp["texts_collapsed"] = sum(1 for t in widgets(tk.Text) if t.winfo_ismapped())
                exp_btn.invoke()
                self.update()
                shown = [t for t in widgets(tk.Text) if t.winfo_ismapped()]
                seen_exp["text_shown"] = len(shown) == 1 and shown[0].get("1.0", "end-1c") == full_text
                seen_exp["btn_text_open"] = exp_btn.cget("text")
                ok_btn = [b for b in btns if b.cget("text") == "OK"][0]
                seen_exp["ok_visible_open"] = bool(ok_btn.winfo_ismapped())
                seen_exp["height_open"] = self.winfo_height()
                exp_btn.invoke()
                self.update()
                seen_exp["texts_closed"] = sum(1 for t in widgets(tk.Text) if t.winfo_ismapped())
                seen_exp["ok_visible_closed"] = bool(ok_btn.winfo_ismapped())
                exp_btn.invoke()
                self.update()
                ok_btn.invoke()

            self.after(80, act)
            orig_wait(self, window)

        tk.Tk.wait_window = _driver_expand
        try:
            val3 = vk._tk_dialog("t", "Will run: python3 (3 args)...", hidden=True, ok_label="OK",
                                 timeout=15, has_entry=True, allow_copy=False, expand_text=full_text)
        finally:
            tk.Tk.wait_window = orig_wait
        assert val3 == "", (val3, seen_exp)
        assert seen_exp.get("btn_visible") and seen_exp.get("texts_collapsed") == 0, seen_exp
        assert seen_exp.get("text_shown") and "Hide full command" in seen_exp.get("btn_text_open", ""), seen_exp
        assert seen_exp.get("ok_visible_open") and seen_exp.get("ok_visible_closed"), seen_exp
        assert seen_exp.get("texts_closed") == 0 and seen_exp.get("height_open", 0) >= 200, seen_exp
        ok("Tk unlock dialog: 'Show full command' expands to the exact sanitized text; buttons stay visible")

    print(f"\nAll passed: {len(PASSED)} checks")
    return 0


if __name__ == "__main__":
    sys.exit(main())
