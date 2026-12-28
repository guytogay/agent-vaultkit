#!/usr/bin/env python3
"""vaultkit — encrypt credential records into portable text ciphertext (stateless).

Usage:
  Encrypt a credential record (JSON recommended) into a block of ASCII ciphertext
  that you can store in any text medium; decrypt it later behind a password prompt.

Commands:
  python3 vaultkit.py seal   <plaintext-file> -o <ciphertext-file> --id <CRED-ID>
  python3 vaultkit.py unseal <ciphertext-file|-> [--requester NAME] [--timeout SEC]
  python3 vaultkit.py info   <ciphertext-file|->
  python3 vaultkit.py capture --id <CRED-ID> -o <ciphertext-file> [--system S] [--kind K]
                              [--ask-username] [--username U] [--requester NAME] [--hint TEXT]
                              [--timeout SEC] [--json]
  python3 vaultkit.py exec   --label "<what for>" [--from <ciphertext-file>] [--ask-username]
                              [--secret-env NAME] [--user-env NAME] [--requester NAME] [--hint TEXT]
                              [--timeout SEC] -- <command...>
  python3 vaultkit.py version

  capture: a small dialog wizard. It asks for the values first (username if --ask-username,
           then the secret), then the master password (typed twice), then shows a summary
           and asks for confirmation before writing. Invalid input re-opens the dialog with
           the reason, so nothing has to be retyped from the start. The secret is sealed
           immediately, never printed, never written as plaintext.
  exec:    inject a secret into a child process environment (never argv, never printed).
           Without --from, the human types a one-time value in the dialog and nothing is
           saved (OTP / verification code / ad-hoc token). With --from, a stored record
           is decrypted in memory after the master-password dialog and injected the same way.

Notes:
  - Ciphertext is ASCII text (BEGIN/END markers around a Base64 JSON envelope).
  - The password is read only from a dialog (macOS native dialog; Tk elsewhere) or
    from --pass-fd for tests. There is no --password flag; nothing is logged.
  - --timeout N  : seconds before a dialog gives up (default 300, 0 = no timeout).
  - --requester X: shown at the top of every dialog ("Requested by: X").
  - KDF: scrypt(N=32768,r=8,p=1) -> AES-256-GCM; AAD binds cred_id (changing the id breaks decryption).
  - unseal writes plaintext to stdout only; it does not touch the source or create temp files.

Exit codes:
  0 ok, 1 error, 2 wrong password, 4 dialog timed out, 130 cancelled by the human.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import datetime as _dt
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

VERSION = "1.2.0"
ARMOR_BEGIN = "-----BEGIN VAULTKIT MESSAGE-----"
ARMOR_END = "-----END VAULTKIT MESSAGE-----"
MAX_INPUT = 2 * 1024 * 1024  # 2 MiB
SCRYPT_N, SCRYPT_R, SCRYPT_P, DK_LEN = 32768, 8, 1, 32
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")


class VaultKitError(Exception):
    """Error that can be shown to the user."""


class BadPassword(VaultKitError):
    """Wrong password, or the ciphertext was modified."""


class BadCiphertext(VaultKitError):
    """Malformed ciphertext."""


def _aesgcm():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except Exception as exc:  # pragma: no cover
        raise VaultKitError(
            "missing dependency 'cryptography'. Install it first:\n"
            "  python3 -m pip install --no-index --find-links wheels cryptography\n"
            "or: python3 -m pip install 'cryptography>=44'\n"
            f"({type(exc).__name__}: {exc})"
        ) from exc
    return AESGCM


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _b64d(s: str, what: str = "field") -> bytes:
    try:
        return base64.b64decode(s.encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError) as exc:
        raise BadCiphertext(f"{what} is not valid Base64") from exc


def _now_iso() -> str:
    return _dt.datetime.now(_dt.timezone(_dt.timedelta(hours=8))).isoformat(timespec="seconds")


def _derive(password: str, salt: bytes, n: int = SCRYPT_N, r: int = SCRYPT_R, p: int = SCRYPT_P) -> bytes:
    if not password:
        raise VaultKitError("password must not be empty")
    if not (2 ** 14 <= n <= 2 ** 20 and 1 <= r <= 32 and 1 <= p <= 16):
        raise BadCiphertext("KDF parameters out of range")
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p,
                          maxmem=256 * 1024 * 1024, dklen=DK_LEN)


# ── Envelope format ─────────────────────────────────────────────────────

def encrypt_bytes(cred_id: str, password: str, data: bytes, created: str | None = None) -> str:
    """Encrypt and return the armored text ciphertext."""
    if not isinstance(cred_id, str) or not ID_RE.match(cred_id):
        raise VaultKitError("--id may contain only letters, digits, dot, underscore and hyphen (1-80 chars), e.g. CRED-EXAMPLE-01")
    if not data:
        raise VaultKitError("plaintext is empty")
    if len(data) > MAX_INPUT:
        raise VaultKitError(f"plaintext too large (limit {MAX_INPUT // 1024} KiB)")
    AESGCM = _aesgcm()
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = _derive(password, salt)
    aad = f"vaultkit:v1:{cred_id}".encode("utf-8")
    ct = AESGCM(key).encrypt(nonce, data, aad)  # includes the 16-byte tag
    env = {
        "v": 1,
        "cred_id": cred_id,
        "created": created or _now_iso(),
        "kdf": {"name": "scrypt", "n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P, "salt": _b64e(salt)},
        "aead": "AES-256-GCM",
        "nonce": _b64e(nonce),
        "ct": _b64e(ct),
    }
    b64 = base64.b64encode(json.dumps(env, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).decode("ascii")
    lines = [ARMOR_BEGIN]
    lines += [b64[i:i + 64] for i in range(0, len(b64), 64)]
    lines.append(ARMOR_END)
    return "\n".join(lines) + "\n"


def parse_envelope(text: str) -> dict:
    """Parse the envelope from armor / raw Base64 / JSON; structural checks only, no password."""
    if not isinstance(text, str) or not text.strip():
        raise BadCiphertext("ciphertext is empty")
    t = text.strip()
    payload: bytes
    if ARMOR_BEGIN in t:
        lines = t.splitlines()
        try:
            i = lines.index(ARMOR_BEGIN)
            j = lines.index(ARMOR_END, i + 1)
        except ValueError as exc:
            raise BadCiphertext("incomplete BEGIN/END markers") from exc
        body = "".join(x.strip() for x in lines[i + 1:j])
        payload = _b64d(body, "armored payload")
    elif t.startswith("{"):
        payload = t.encode("utf-8")
    else:
        payload = _b64d("".join(t.split()), "ciphertext")
    try:
        env = json.loads(payload.decode("utf-8"))
    except Exception as exc:
        raise BadCiphertext("ciphertext payload is not valid JSON") from exc
    if not isinstance(env, dict) or env.get("v") != 1:
        raise BadCiphertext("unknown ciphertext version")
    if env.get("aead") != "AES-256-GCM":
        raise BadCiphertext("unsupported algorithm")
    if not isinstance(env.get("cred_id"), str) or not ID_RE.match(env["cred_id"]):
        raise BadCiphertext("invalid cred_id")
    kdf = env.get("kdf")
    if not isinstance(kdf, dict) or kdf.get("name") != "scrypt":
        raise BadCiphertext("invalid KDF fields")
    for k in ("n", "r", "p"):
        if not isinstance(kdf.get(k), int):
            raise BadCiphertext("invalid KDF fields")
    _b64d(kdf.get("salt", ""), "salt")
    _b64d(env.get("nonce", ""), "nonce")
    _b64d(env.get("ct", ""), "ct")
    return env


def decrypt_envelope(env: dict, password: str) -> bytes:
    AESGCM = _aesgcm()
    salt = _b64d(env["kdf"]["salt"], "salt")
    nonce = _b64d(env["nonce"], "nonce")
    ct = _b64d(env["ct"], "ct")
    key = _derive(password, salt, env["kdf"]["n"], env["kdf"]["r"], env["kdf"]["p"])
    aad = f"vaultkit:v1:{env['cred_id']}".encode("utf-8")
    try:
        return AESGCM(key).decrypt(nonce, ct, aad)
    except Exception as exc:
        raise BadPassword("wrong password, or the ciphertext was modified") from exc


def envelope_info(env: dict) -> dict:
    return {
        "v": env["v"],
        "cred_id": env["cred_id"],
        "created": env.get("created", ""),
        "kdf": {"name": "scrypt", "n": env["kdf"]["n"], "r": env["kdf"]["r"], "p": env["kdf"]["p"]},
        "aead": env["aead"],
        "ciphertext_bytes": len(env["ct"]),
    }


# ── Dialog layer (dialog only; never a CLI flag; never logged) ─────────
#
# The human types secrets into a native dialog and they come back here; the
# passwords/values never appear in argv, logs or the agent's transcript.
# Exit codes: 0 ok, 1 error, 2 wrong password, 4 dialog timed out, 130 cancelled.
# Contract:
#   ask  -> returns the text on OK, None on Cancel, raises DialogTimeout on timeout
#   confirm -> True when the OK button is clicked, False on Cancel/timeout
# macOS AppleScript: a Cancel click is reported either as error -128 (older
# systems) or normally with `button returned` = "Cancel" (macOS 27+); both paths
# are handled.

SENTINEL_CANCEL = "__VAULTKIT_CANCEL__"
SENTINEL_TIMEOUT = "__VAULTKIT_TIMEOUT__"
DEFAULT_TIMEOUT = 300  # seconds; 0 disables the timeout
DIALOG_ATTEMPTS = 3    # wrong master-password attempts before giving up


class DialogTimeout(VaultKitError):
    """The human did not answer the dialog within --timeout seconds."""

    def __init__(self, seconds: int):
        super().__init__(
            f"dialog timed out after {int(seconds)}s — nothing was saved and no command was started"
        )
        self.seconds = int(seconds)


def _timeout(a) -> int:
    t = getattr(a, "timeout", DEFAULT_TIMEOUT)
    if t is None:
        t = DEFAULT_TIMEOUT
    if isinstance(t, bool) or not isinstance(t, int) or t < 0:
        raise VaultKitError("--timeout must be a non-negative number of seconds (0 = no timeout)")
    return t


def _giving_up(timeout: int) -> str:
    return f" giving up after {int(timeout)}" if timeout else ""


def _osa_run(script: str, *args) -> str:
    try:
        cp = subprocess.run(["osascript", "-e", script, *args], capture_output=True, text=True)
    except FileNotFoundError as exc:
        raise VaultKitError("osascript not found; cannot show the dialog") from exc
    if cp.returncode != 0:
        raise VaultKitError("dialog failed: " + (cp.stderr.strip()[:200] or "unknown error"))
    return cp.stdout[:-1] if cp.stdout.endswith("\n") else cp.stdout


def _osascript_ask(title: str, prompt: str, hidden: bool = False, timeout: int = 0):
    script = (
        "on run argv\n"
        "  set t to item 1 of argv\n"
        "  set p to item 2 of argv\n"
        "  try\n"
        '    set r to display dialog p with title t default answer ""'
        + (" with hidden answer" if hidden else "")
        + _giving_up(timeout)
        + ' buttons {"Cancel", "OK"} default button "OK" with icon caution\n'
        "  on error number -128\n"
        f'    return "{SENTINEL_CANCEL}"\n'
        "  end try\n"
        "  try\n"
        f'    if (gave up of r) is true then return "{SENTINEL_TIMEOUT}"\n'
        "  end try\n"
        f'  if (button returned of r) is "Cancel" then return "{SENTINEL_CANCEL}"\n'
        "  return text returned of r\n"
        "end run"
    )
    out = _osa_run(script, title, prompt)
    if out == SENTINEL_CANCEL:
        return None
    if out == SENTINEL_TIMEOUT:
        raise DialogTimeout(timeout)
    return out


def _osascript_confirm(title: str, prompt: str, ok_label: str = "Save", timeout: int = 0) -> bool:
    script = (
        "on run argv\n"
        "  set t to item 1 of argv\n"
        "  set p to item 2 of argv\n"
        "  set b to item 3 of argv\n"
        "  try\n"
        '    set r to display dialog p with title t buttons {"Cancel", b} default button b with icon caution'
        + _giving_up(timeout) + "\n"
        "  on error number -128\n"
        f'    return "{SENTINEL_CANCEL}"\n'
        "  end try\n"
        "  try\n"
        f'    if (gave up of r) is true then return "{SENTINEL_TIMEOUT}"\n'
        "  end try\n"
        f'  if (button returned of r) is "Cancel" then return "{SENTINEL_CANCEL}"\n'
        "  return button returned of r\n"
        "end run"
    )
    out = _osa_run(script, title, prompt, ok_label)
    if out == SENTINEL_CANCEL:
        return False
    if out == SENTINEL_TIMEOUT:
        raise DialogTimeout(timeout)
    return out == ok_label


def _tk_dialog(title: str, prompt: str, hidden: bool = False, ok_label: str = "OK",
               timeout: int = 0, has_entry: bool = True):
    """Custom Tk dialog (used outside macOS). Returns entered text / True on OK, None on cancel."""
    try:
        import tkinter as tk
    except Exception as exc:
        raise VaultKitError(f"no usable GUI (tkinter): {exc}") from exc
    root = tk.Tk()
    try:
        root.withdraw()
        try:
            root.attributes("-topmost", True)
        except Exception:
            pass
        top = tk.Toplevel(root)
        top.title(title)
        try:
            top.attributes("-topmost", True)
        except Exception:
            pass
        tk.Label(top, text=prompt, justify="left", wraplength=560).pack(padx=12, pady=(12, 6))
        ent = None
        if has_entry:
            ent = tk.Entry(top, show="*" if hidden else "", width=46)
            ent.pack(padx=12, pady=6)
            ent.focus_set()
        state = {"value": None, "timed_out": False}

        def _ok(event=None):
            state["value"] = ent.get() if ent is not None else True
            top.destroy()

        def _cancel(event=None):
            state["value"] = None
            top.destroy()

        def _on_timeout():
            if not state["value"] and top.winfo_exists():
                state["timed_out"] = True
                top.destroy()

        bar = tk.Frame(top)
        bar.pack(padx=12, pady=(4, 12))
        tk.Button(bar, text="Cancel", command=_cancel).pack(side="left", padx=4)
        tk.Button(bar, text=ok_label, command=_ok).pack(side="left", padx=4)
        top.bind("<Return>", _ok)
        top.bind("<Escape>", _cancel)
        if timeout:
            top.after(int(timeout) * 1000, _on_timeout)
        top.grab_set()
        root.wait_window(top)
        if state["timed_out"]:
            raise DialogTimeout(timeout)
        return state["value"]
    finally:
        try:
            root.destroy()
        except Exception:
            pass


def dialog_ask(title: str, prompt: str, hidden: bool = False, timeout: int = 0):
    """One text field. Returns the typed string, or None if the human cancelled."""
    if sys.platform == "darwin":
        return _osascript_ask(title, prompt, hidden=hidden, timeout=timeout)
    return _tk_dialog(title, prompt, hidden=hidden, ok_label="OK", timeout=timeout, has_entry=True)


def dialog_confirm(title: str, prompt: str, ok_label: str = "Save", timeout: int = 0) -> bool:
    """Message with Cancel / ok_label buttons. True only when ok_label is clicked."""
    if sys.platform == "darwin":
        return bool(_osascript_confirm(title, prompt, ok_label=ok_label, timeout=timeout))
    return _tk_dialog(title, prompt, ok_label=ok_label, timeout=timeout, has_entry=False) is True


def _dlg_title(what: str, step: int = 0, total: int = 0) -> str:
    return f"VaultKit · {what} — Step {step}/{total}" if step and total else f"VaultKit · {what}"


def _dlg_body(*lines: str) -> str:
    return "\n".join(x for x in lines if x)


def ask_new_password(requester: str = "", timeout: int = 0, step: int = 0, total: int = 0):
    """Set a new master password (>= 8 chars, typed twice). Retries inside the dialog; None on cancel."""
    notice = ""
    head = [f"Step {step}/{total}" if step and total else "", f"Requested by: {requester}" if requester else ""]
    while True:
        prompt = _dlg_body(
            *head, notice,
            "Choose the master password that will lock this ciphertext (at least 8 characters).",
            "It is never stored: if it is lost, the ciphertext cannot be recovered.",
        )
        pw = dialog_ask(_dlg_title("Encrypt", step, total), prompt, hidden=True, timeout=timeout)
        if pw is None:
            return None
        if len(pw) < 8:
            notice = "That password was shorter than 8 characters — please choose another."
            continue
        prompt2 = _dlg_body(*head, "Type the same master password again to confirm.")
        pw2 = dialog_ask(_dlg_title("Encrypt", step, total), prompt2, hidden=True, timeout=timeout)
        if pw2 is None:
            return None
        if pw2 != pw:
            notice = "The two entries did not match — please start over."
            continue
        return pw


def ask_unlock_decrypt(env: dict, requester: str = "", timeout: int = 0, attempts: int = DIALOG_ATTEMPTS):
    """Ask for the master password until it decrypts env. None on cancel; raises BadPassword after attempts."""
    notice = ""
    head = [f"Requested by: {requester}" if requester else ""]
    for i in range(attempts):
        prompt = _dlg_body(*head, notice, f"Enter the master password to unlock {env['cred_id']}.")
        pw = dialog_ask("VaultKit · Unlock", prompt, hidden=True, timeout=timeout)
        if pw is None:
            return None
        try:
            return decrypt_envelope(env, pw)
        except BadPassword:
            notice = f"Wrong password (attempt {i + 1} of {attempts}) — try again, or click Cancel."
    raise BadPassword("wrong password, or the ciphertext was modified")


def _read_pfd(fd: int) -> str:
    try:
        with os.fdopen(fd, "r", encoding="utf-8", closefd=True) as f:
            line = f.readline()
    except OSError as exc:
        raise VaultKitError(f"failed to read --pass-fd: {exc}") from exc
    if not line:
        raise VaultKitError("--pass-fd did not yield a password line")
    return line.rstrip("\r\n")


def _read_values_fd(fd: int, count: int) -> list[str]:
    """Read COUNT lines from a test-only pipe (never used interactively)."""
    try:
        with os.fdopen(fd, "r", encoding="utf-8", closefd=True) as f:
            raw = f.read()
    except OSError as exc:
        raise VaultKitError(f"failed to read --values-fd: {exc}") from exc
    lines = raw.splitlines()
    if len(lines) < count:
        raise VaultKitError(f"--values-fd did not yield enough lines (need {count})")
    return lines[:count]


ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


# ── File IO ─────────────────────────────────────────────────────────────

def _read_cipher_text(path: str) -> str:
    if path == "-":
        raw = sys.stdin.buffer.read(MAX_INPUT + 65536)
    else:
        p = Path(path)
        if not p.is_file():
            raise VaultKitError(f"ciphertext file not found: {p}")
        if p.stat().st_size > MAX_INPUT:
            raise VaultKitError("ciphertext file is too large")
        raw = p.read_bytes()
    return raw.decode("utf-8", errors="strict")


# ── Commands ────────────────────────────────────────────────────────────

def cmd_seal(a) -> int:
    src = Path(a.plain)
    if not src.is_file():
        raise VaultKitError(f"plaintext file not found: {src}")
    data = src.read_bytes()
    if a.pass_fd is not None:
        pw = _read_pfd(a.pass_fd)
    else:
        pw = ask_new_password(requester=getattr(a, "requester", "") or "", timeout=_timeout(a))
        if pw is None:
            print("Cancelled.", file=sys.stderr)
            return 130
    text = encrypt_bytes(a.id, pw, data)
    out = Path(a.out)
    if out.exists():
        raise VaultKitError(f"target already exists, refusing to overwrite: {out} (rename or move it first)")
    out.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(out, "x", encoding="utf-8") as f:
            f.write(text)
    except FileExistsError as exc:
        raise VaultKitError(f"target already exists, refusing to overwrite: {out}") from exc
    try:
        os.chmod(out, 0o600)
    except OSError:
        pass
    print(f"Encrypted -> {out}  (cred_id={a.id}, {len(text.encode('utf-8'))} bytes)")
    print(f"Note: plaintext {src} is still on disk; delete it when done. Store the ciphertext as text wherever you like.")
    return 0


def cmd_unseal(a) -> int:
    env = parse_envelope(_read_cipher_text(a.cipher))
    if a.pass_fd is not None:
        data = decrypt_envelope(env, _read_pfd(a.pass_fd))
    else:
        data = ask_unlock_decrypt(env, requester=getattr(a, "requester", "") or "", timeout=_timeout(a))
        if data is None:
            print("Cancelled.", file=sys.stderr)
            return 130
    out = getattr(sys.stdout, "buffer", None)
    if out is None:
        sys.stdout.write(data.decode("utf-8", errors="replace"))
    else:
        out.write(data)
        out.flush()
    return 0


def cmd_capture(a) -> int:
    """Dialog wizard: values first, master password next, confirm page last; then seal in memory."""
    out = Path(a.out)
    if out.exists():
        raise VaultKitError(f"target already exists, refusing to overwrite: {out} (rename or move it first)")
    timeout = _timeout(a)
    requester = getattr(a, "requester", "") or ""
    hint = getattr(a, "hint", "") or ""
    where = f" ({a.system})" if a.system else ""
    username = a.username or None
    need_user = bool(a.ask_username) and username is None
    use_dialog_values = a.values_fd is None
    use_dialog_pw = a.pass_fd is None
    confirm_page = use_dialog_values and use_dialog_pw
    total = 0
    if use_dialog_values:
        total = (1 if need_user else 0) + 1 + (1 if use_dialog_pw else 0) + (1 if confirm_page else 0)
    step = 0
    head = [f"Requested by: {requester}" if requester else ""]

    if use_dialog_values:
        if need_user:
            step += 1
            notice = ""
            while True:
                prompt = _dlg_body(
                    f"Step {step}/{total}", *head, notice,
                    f"Enter the username for {a.id}{where}.",
                    "It is stored as plain metadata (not a secret). Leave it empty if there is none.",
                )
                u = dialog_ask(_dlg_title("Capture", step, total), prompt, hidden=False, timeout=timeout)
                if u is None:
                    print("Cancelled.", file=sys.stderr)
                    return 130
                username = u.strip() or None
                break
        step += 1
        notice = ""
        while True:
            prompt = _dlg_body(
                f"Step {step}/{total}", *head, notice,
                f"Enter the secret for {a.id}{where}.",
                hint,
                "It goes straight into the encrypted record — never printed, never shown to the agent.",
            )
            secret = dialog_ask(_dlg_title("Capture", step, total), prompt, hidden=True, timeout=timeout)
            if secret is None:
                print("Cancelled.", file=sys.stderr)
                return 130
            if secret == "":
                notice = "The secret was empty — nothing captured yet. Please enter it again."
                continue
            break
    else:
        vals = _read_values_fd(a.values_fd, (1 if need_user else 0) + 1)
        if need_user:
            username, secret = vals[0], vals[-1]
        else:
            secret = vals[0]
        if not secret:
            raise VaultKitError("secret is empty; nothing captured")

    if use_dialog_pw:
        if use_dialog_values:
            step += 1
        pw = ask_new_password(requester=requester, timeout=timeout,
                              step=step if use_dialog_values else 0, total=total)
        if pw is None:
            print("Cancelled.", file=sys.stderr)
            return 130
    else:
        pw = _read_pfd(a.pass_fd)

    rec: dict = {"cred_id": a.id}
    if a.system:
        rec["system"] = a.system
    if a.kind:
        rec["kind"] = a.kind
    if username:
        rec["username"] = username
    rec["secret"] = secret
    for k in ("url", "scope", "note"):
        v = getattr(a, k, None)
        if v:
            rec[k] = v
    rec["updated"] = _now_iso()
    text = encrypt_bytes(a.id, pw, json.dumps(rec, ensure_ascii=False, indent=2).encode("utf-8"))
    text_bytes = text.encode("utf-8")
    fp = hashlib.sha256(text_bytes).hexdigest()[:16]

    if confirm_page:
        step += 1
        summary = _dlg_body(
            f"Step {step}/{total}", *head,
            "Save this credential?",
            f"  cred_id : {a.id}",
            f"  system  : {a.system or '-'}",
            f"  kind    : {a.kind}",
            f"  username: {username or '(none)'}",
            f"  secret  : hidden, {len(secret)} characters",
            f"  file    : {out}  ({len(text_bytes)} bytes, sha256:{fp})",
            "Cancel discards it; nothing is written.",
        )
        if not dialog_confirm(_dlg_title("Confirm", step, total), summary, ok_label="Save", timeout=timeout):
            print("Cancelled.", file=sys.stderr)
            return 130

    out.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(out, "x", encoding="utf-8") as f:
            f.write(text)
    except FileExistsError as exc:
        raise VaultKitError(f"target already exists, refusing to overwrite: {out}") from exc
    try:
        os.chmod(out, 0o600)
    except OSError:
        pass
    if getattr(a, "json", False):
        print(json.dumps({
            "cred_id": a.id, "system": a.system or None, "kind": a.kind, "username": username,
            "path": str(out), "bytes": len(text_bytes), "sha256": fp,
        }, ensure_ascii=False))
    else:
        print(f"Captured -> {out}  (cred_id={a.id}, kind={a.kind}, username={username or '-'}, "
              f"sha256:{fp}, {len(text_bytes)} bytes)")
        print("The secret was typed in the dialog; no plaintext file was created. Keep the ciphertext where your workflow stores credentials.")
    return 0


def cmd_exec(a) -> int:
    """Run a command with a secret injected through the environment (never argv)."""
    cmd = list(a.command or [])
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        raise VaultKitError("exec needs a command after --")
    senv = a.secret_env or "VAULTKIT_SECRET"
    if not ENV_NAME_RE.match(senv):
        raise VaultKitError(f"invalid --secret-env name: {senv!r}")
    if a.user_env and not ENV_NAME_RE.match(a.user_env):
        raise VaultKitError(f"invalid --user-env name: {a.user_env!r}")
    timeout = _timeout(a)
    requester = getattr(a, "requester", "") or ""
    hint = getattr(a, "hint", "") or ""
    head = [f"Requested by: {requester}" if requester else ""]
    username = None
    if a.from_file:
        env_obj = parse_envelope(_read_cipher_text(a.from_file))
        if a.pass_fd is not None:
            data = decrypt_envelope(env_obj, _read_pfd(a.pass_fd))
        else:
            data = ask_unlock_decrypt(env_obj, requester=requester, timeout=timeout)
            if data is None:
                print("Cancelled.", file=sys.stderr)
                return 130
        try:
            rec = json.loads(data.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise VaultKitError("decrypted record is not valid JSON") from exc
        secret = rec.get("secret") if isinstance(rec, dict) else None
        username = rec.get("username") if isinstance(rec, dict) else None
        if not isinstance(secret, str) or not secret:
            raise VaultKitError("decrypted record has no usable 'secret' field")
    else:
        need_user = bool(a.user_env) and bool(a.ask_username)
        if a.values_fd is not None:
            vals = _read_values_fd(a.values_fd, (1 if need_user else 0) + 1)
            if need_user:
                username, secret = vals[0], vals[-1]
            else:
                secret = vals[0]
        else:
            total = (1 if need_user else 0) + 1
            step = 0
            if need_user:
                step += 1
                notice = ""
                while True:
                    prompt = _dlg_body(
                        f"Step {step}/{total}", *head, notice, a.label,
                        f"Enter the username for this one-time use. NOT saved; passed only as ${a.user_env}.",
                    )
                    u = dialog_ask(_dlg_title("One-time input", step, total), prompt, hidden=False, timeout=timeout)
                    if u is None:
                        print("Cancelled.", file=sys.stderr)
                        return 130
                    if not u.strip():
                        notice = "The username was empty — it is required for --user-env. Please enter it again."
                        continue
                    username = u.strip()
                    break
            step += 1
            notice = ""
            while True:
                prompt = _dlg_body(
                    f"Step {step}/{total}", *head, notice, a.label, hint,
                    f"Enter the one-time value. NOT saved; passed only to the launched command as ${senv}.",
                    "Do not paste this into chat.",
                )
                secret = dialog_ask(_dlg_title("One-time input", step, total), prompt, hidden=True, timeout=timeout)
                if secret is None:
                    print("Cancelled.", file=sys.stderr)
                    return 130
                if secret == "":
                    notice = "The value was empty — the command was not started. Please enter it again."
                    continue
                break
        if not secret:
            raise VaultKitError("secret is empty; command not started")
    child_env = os.environ.copy()
    child_env[senv] = secret
    if a.user_env:
        if not username:
            raise VaultKitError(f"--user-env {a.user_env} needs a username (use --ask-username, --from a record with username, or --username)")
        child_env[a.user_env] = username
    print(f"vaultkit: running command with secret in ${senv} (value not printed)", file=sys.stderr)
    try:
        cp = subprocess.run(cmd, env=child_env)
    except FileNotFoundError as exc:
        raise VaultKitError(f"command not found: {cmd[0]}") from exc
    return cp.returncode if cp.returncode >= 0 else 128 - cp.returncode


def cmd_info(a) -> int:
    env = parse_envelope(_read_cipher_text(a.cipher))
    print(json.dumps(envelope_info(env), ensure_ascii=False, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="vaultkit", description="Encrypt credential records as portable text ciphertext (stateless)")
    ap.add_argument("--version", action="store_true", help="show version")
    sub = ap.add_subparsers(dest="cmd")

    p = sub.add_parser("seal", help="encrypt a plaintext file into text ciphertext (password dialog twice)")
    p.add_argument("plain", help="plaintext file path (JSON recommended)")
    p.add_argument("-o", "--out", required=True, help="output ciphertext file (must not exist)")
    p.add_argument("--id", required=True, help="credential id, e.g. CRED-EXAMPLE-01; bound during decryption")
    p.add_argument("--requester", default="", help="who is asking; shown in the dialog")
    p.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="seconds before a dialog gives up (0 = never)")
    p.add_argument("--pass-fd", type=int, default=None, help=argparse.SUPPRESS)
    p.set_defaults(func=cmd_seal)

    p = sub.add_parser("unseal", help="decrypt and print the plaintext to stdout (one password dialog)")
    p.add_argument("cipher", help="ciphertext file; '-' reads from stdin")
    p.add_argument("--requester", default="", help="who is asking; shown in the dialog")
    p.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="seconds before a dialog gives up (0 = never)")
    p.add_argument("--pass-fd", type=int, default=None, help=argparse.SUPPRESS)
    p.set_defaults(func=cmd_unseal)

    p = sub.add_parser("info", help="show ciphertext header only (no password)")
    p.add_argument("cipher", help="ciphertext file; '-' reads from stdin")
    p.set_defaults(func=cmd_info)

    p = sub.add_parser("capture", help="seal a credential typed by the human in the dialog (no plaintext file, never printed)")
    p.add_argument("--id", required=True, help="credential id, e.g. CRED-EXAMPLE-01")
    p.add_argument("-o", "--out", required=True, help="output ciphertext file (must not exist)")
    p.add_argument("--system", default="", help="system / service name (non-secret metadata)")
    p.add_argument("--kind", default="credential", help="password / api_key / token / login / credential ...")
    p.add_argument("--username", default=None, help="username known to the caller (non-secret)")
    p.add_argument("--ask-username", action="store_true", help="also ask the human for the username in the dialog")
    p.add_argument("--url", default=None, help="optional non-secret metadata")
    p.add_argument("--scope", default=None, help="optional non-secret metadata")
    p.add_argument("--note", default=None, help="optional non-secret metadata")
    p.add_argument("--requester", default="", help="who is asking; shown in the dialog")
    p.add_argument("--hint", default="", help="short hint about the secret format, shown in the dialog (not stored)")
    p.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="seconds before a dialog gives up (0 = never)")
    p.add_argument("--json", action="store_true", help="print a machine-readable JSON summary on success")
    p.add_argument("--pass-fd", type=int, default=None, help=argparse.SUPPRESS)
    p.add_argument("--values-fd", type=int, default=None, help=argparse.SUPPRESS)
    p.set_defaults(func=cmd_capture)

    p = sub.add_parser("exec", help="run a command with a secret injected via env (one-time dialog input, or --from stored ciphertext)")
    p.add_argument("--label", required=True, help="what the value is for; shown in the dialog and the audit line")
    p.add_argument("--from", dest="from_file", default=None, help="use a stored ciphertext record instead of asking for a value")
    p.add_argument("--ask-username", action="store_true", help="also ask the human for a username (with --user-env)")
    p.add_argument("--secret-env", default="VAULTKIT_SECRET", help="child env var that receives the secret (default VAULTKIT_SECRET)")
    p.add_argument("--user-env", default=None, help="child env var that receives the username (optional)")
    p.add_argument("--requester", default="", help="who is asking; shown in the dialog")
    p.add_argument("--hint", default="", help="short hint about the value format, shown in the dialog")
    p.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="seconds before a dialog gives up (0 = never)")
    p.add_argument("--pass-fd", type=int, default=None, help=argparse.SUPPRESS)
    p.add_argument("--values-fd", type=int, default=None, help=argparse.SUPPRESS)
    p.add_argument("command", nargs=argparse.REMAINDER, help="command to run, after --")
    p.set_defaults(func=cmd_exec)

    p = sub.add_parser("version", help="show version")
    p.set_defaults(func=lambda a: (print(f"vaultkit {VERSION}"), 0)[1])
    return ap


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    ap = build_parser()
    if not argv:
        ap.print_help()
        return 0
    a = ap.parse_args(argv)
    if a.version:
        print(f"vaultkit {VERSION}")
        return 0
    if not getattr(a, "cmd", None):
        ap.print_help()
        return 0
    try:
        return int(a.func(a) or 0)
    except DialogTimeout as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 4
    except BadPassword as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except VaultKitError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    except UnicodeDecodeError:
        print("error: file is not valid UTF-8 text", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Cancelled.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
