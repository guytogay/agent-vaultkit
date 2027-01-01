#!/usr/bin/env python3
"""vaultkit — encrypt credential records into portable text ciphertext (stateless).

Usage:
  Encrypt a credential record (JSON recommended) into a block of ASCII ciphertext
  that you can store in any text medium; decrypt it later behind a password prompt.

Commands:
  <validated-python> vaultkit.py seal   <plaintext-file> -o <ciphertext-file> --id <CRED-ID>
  <validated-python> vaultkit.py unseal <ciphertext-file|-> [--requester NAME] [--timeout SEC]
  <validated-python> vaultkit.py info   <ciphertext-file|->
  <validated-python> vaultkit.py capture --id <CRED-ID> -o <ciphertext-file> [--system S] [--kind K]
                              [--ask-username] [--username U] [--requester NAME] [--hint TEXT]
                              [--timeout SEC] [--json]
  <validated-python> vaultkit.py exec   --label "<what for>" [--from <ciphertext-file>] [--ask-username]
                              [--secret-env NAME] [--user-env NAME] [--requester NAME] [--hint TEXT]
                              [--timeout SEC] -- <command...>
  <validated-python> vaultkit.py version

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
  - Secret fields are masked, with a small eye icon at the right of the field (Tk dialog)
    that reveals the text and turns into a slashed eye to hide it again; non-secret fields
    (username, metadata) are shown in plain text.
  - --requester X: shown at the top of every dialog as "Requested by: X (self-reported, not verified)".
  - Masked fields (secrets, master passwords) allow paste and Select All, but Copy / Cut are
    disabled so the value is not left in the clipboard history; plain fields allow all four.
  - KDF: scrypt(N=32768,r=8,p=1) -> AES-256-GCM; AAD binds cred_id (changing the id breaks decryption).
  - unseal writes plaintext to stdout only; it does not touch the source or create temp files.

Exit codes (VaultKit's own outcomes use 200+, so they never collide with an ordinary child
command result; an exec child's exit code is passed through unchanged):
  200 wrong password (after 3 attempts) or modified ciphertext
  201 cancelled before any command was started / Save not clicked
  202 a dialog timed out (--timeout)
  203 VaultKit error before the command ran or before anything was written
  exec only: once the command starts, vaultkit exits with the command's own exit code
             (128+N if the command was killed by signal N); 0 means the command succeeded.
  204 exec only: the command was started and then interrupted (SIGINT/Ctrl+C, SIGTERM,
             SIGHUP; on Windows SIGBREAK / Ctrl+Break where available); its result is
             UNKNOWN and it may still be running -- verify before retrying. Nothing is
             claimed as "cancelled"; no vaultkit-child-exit line is printed. Uncatchable
             kills (SIGKILL, forced TerminateProcess, power loss, a console close that the
             OS does not deliver as a catchable signal) leave no chance to report 204:
             treat a missing / generic exit as unknown too and verify before retrying.
  exec command display: the full program argv[0] and every argument (double-quoted with
  explicit boundaries) are shown before the secret is requested, in every exec mode; if
  the preview is truncated the Tk dialog offers 'Show full command', and a backend that
  cannot show it (AppleScript fallback) refuses to authorize (203) instead of proceeding.
  stderr machine lines: VaultKit's own failures print "vaultkit-error: <code> — <reason>";
  whenever the exec command ran, stderr ends with "vaultkit-child-exit: <code> (...)";
  use these lines (not the exit code alone) to tell the two phases apart, because a
  command may itself exit with any code, including 200-203.
"""
from __future__ import annotations

import argparse
import contextvars
import locale
import base64
import binascii
import datetime as _dt
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import unicodedata
from pathlib import Path

VERSION = "1.6.1"

# UI-only language selection; diagnostics, ciphertext and machine output retain
# their existing protocol. No translations are applied to caller-provided text.
_UI_LANGUAGE = contextvars.ContextVar("vaultkit_ui_language", default="en")

def _choose_language(explicit=None):
    if explicit in ("zh-CN", "en"):
        return explicit
    for key in ("LC_ALL", "LC_MESSAGES", "LANG"):
        value = os.environ.get(key)
        if value:
            return "zh-CN" if value.lower().replace("-", "_").startswith(("zh_", "zh.", "chinese")) or value.lower() == "zh" else "en"
    try:
        value = locale.getlocale()[0] or ""
        return "zh-CN" if value.lower().replace("-", "_").startswith(("zh_", "zh.", "chinese")) or value.lower() == "zh" else "en"
    except (ValueError, TypeError, locale.Error):
        return "en"

def _ui(en, zh):
    return zh if _UI_LANGUAGE.get() == "zh-CN" else en

def _step(step, total):
    return _ui(f"Step {step}/{total}", f"第 {step}/{total} 步")

def _requester_label(requester):
    return _ui(f"Requested by: {requester} (self-reported, not verified)", f"申请方：{requester}（自行申报，身份未经验证）") if requester else ""

def _button(label):
    return _ui(label, {"OK":"确定", "Cancel":"取消", "Save":"保存", "Show":"显示", "Hide":"隐藏", "Close":"关闭"}.get(label,label))

def _osa_buttons(script):
    # Only trusted literal script tokens; never replace caller prompt or argv.
    for label in ("Cancel","OK","Show","Hide"):
        script = script.replace('"'+label+'"','"'+_button(label)+'"')
    return script

# VaultKit's own exit codes live in a reserved 200+ block; the exec child's code passes through.
EXIT_BAD_PASSWORD = 200   # wrong master password after 3 attempts, or modified ciphertext
EXIT_CANCELLED = 201      # dialog Cancel / Save not clicked / interrupted
EXIT_TIMEOUT = 202        # a dialog timed out (--timeout)
EXIT_ERROR = 203          # VaultKit error (usage, IO, target exists, command not found, ...)
EXIT_OUTCOME_UNKNOWN = 204  # exec only: the command was started, then interrupted; result UNKNOWN
ARMOR_BEGIN = "-----BEGIN VAULTKIT MESSAGE-----"
ARMOR_END = "-----END VAULTKIT MESSAGE-----"
MAX_INPUT = 2 * 1024 * 1024  # 2 MiB
SCRYPT_N, SCRYPT_R, SCRYPT_P, DK_LEN = 32768, 8, 1, 32
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")

# 64x64 PNG (blue rounded square with a white padlock) used as the dialog window icon,
# so Tk's default feather does not show up in the title bar / taskbar.
_ICON_PNG_B64 = (
    "iVBORw0KGgoAAAANSUhEUgAAAEAAAABACAYAAACqaXHeAAACU0lEQVR42u2brVLEMBDHT/MGvAHy"
    "HLYOW4Wu4RF4g3OIipM4cMhzqM5JFOBwPYeMRC75zwFzc5OkJd1tk97uzM502uZjf002mzRZLFRU"
    "esvZigqrtdXGqrFKiaj5qRPqVkgYXlltEzK4S1HXisPwpdXXjAw/VtR9GWt8mVgzH9I9yhjjaWZa"
    "/qfZmxkCML26Q+Z9vtMn9PH2NHOtQgDaEwDQhoIcOhEtXABq6YIv1kSrLdF2R2S+6E9wjXt4hndG"
    "AFC7ADRSBV7e7w3sK3gXaQQBNC4AIkMfvmqsIK3UkOgCwF7Q4xsNFuQhUTdxABzGS0IQBXD9FDYI"
    "Tm/zsW/iUFwfOkWXIM8sAJzf+Y3B/dtnf1o8C6VF3skDgBE+A/p4drzjgxCClwyAnXFX/uqhfx54"
    "1yXIO2kACGK4nJjPiXIFSiIAfM4vxoFx5jUaAF/QE+O8kEYyOBoVQGx+CiA3AL5+ywkgaR/gGwU4"
    "ASQ9CvjiAC4AyccBvkiQC0AWkaBrLsABIJu5gMsZcgBIfjYI57R+IXr/JDFB3iiDwxGyArjZdM/n"
    "OQVlocwkAKAiU8kQCCwA0BTH/PKulhDbHVgAoD9OLajDZABiHR7SHS6Q4HpIXpMBiG22rvE8tJbY"
    "JVkBCDXZ2C6VFYDQdDb2L5K2APUBGQH49dyH4zeuh4TQ2QE4/k/g+w+gABTAjAFwigJgAmDGmgtw"
    "L5JwbZFpTmg22LBsk8t4PaBm2yiZ6YpQwbpVNrM1wVZks3RGq8KVbpfXAxN6ZEYPTemxOT04qUdn"
    "VVSsfAMMK46Y43+86AAAAABJRU5ErkJggg=="
)



class VaultKitError(Exception):
    """Error that can be shown to the user."""


class BadPassword(VaultKitError):
    """Wrong password, or the ciphertext was modified."""


class _ExecInterrupted(Exception):
    """Raised by a SIGTERM / SIGHUP handler installed around exec's child wait."""

    def __init__(self, signame: str):
        self.signame = signame


class BadCiphertext(VaultKitError):
    """Malformed ciphertext."""


def _aesgcm():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except Exception as exc:  # pragma: no cover
        raise VaultKitError(
            "missing dependency 'cryptography'. Install it first:\n"
            "  <validated-python> -m pip install --no-index --find-links wheels cryptography\n"
            "or: <validated-python> -m pip install 'cryptography>=44'\n"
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
# Exit codes: 0 ok, 200 wrong password, 201 cancelled, 202 dialog timed out, 203 other error.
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
    giving = _giving_up(timeout)
    if not hidden:
        # Non-secret fields (usernames, metadata) are shown in plain text.
        script = (
            "on run argv\n"
            "  set t to item 1 of argv\n"
            "  set p to item 2 of argv\n"
            "  try\n"
            '    set r to display dialog p with title t default answer ""' + giving +
            ' buttons {"Cancel", "OK"} default button "OK" cancel button "Cancel" with icon caution\n'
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
    else:
        # Secret fields are masked, with Show / Hide buttons that re-open the
        # same dialog with the typed text revealed (so the human can check for
        # typos). The text never leaves this osascript process, so it is never
        # in argv/env/files. Timeout restarts after a Show/Hide toggle.
        script = (
            "on run argv\n"
            "  set t to item 1 of argv\n"
            "  set p to item 2 of argv\n"
            "  set isHidden to true\n"
            '  set txt to ""\n'
            "  repeat\n"
            "    try\n"
            "      if isHidden then\n"
            '        set r to display dialog p with title t default answer txt with hidden answer' + giving +
            ' buttons {"Cancel", "Show", "OK"} default button "OK" cancel button "Cancel" with icon caution\n'
            "      else\n"
            '        set r to display dialog p with title t default answer txt' + giving +
            ' buttons {"Cancel", "Hide", "OK"} default button "OK" cancel button "Cancel" with icon caution\n'
            "      end if\n"
            "    on error number -128\n"
            f'      return "{SENTINEL_CANCEL}"\n'
            "    end try\n"
            "    try\n"
            f'      if (gave up of r) is true then return "{SENTINEL_TIMEOUT}"\n'
            "    end try\n"
            "    set b to button returned of r\n"
            "    set txt to text returned of r\n"
            f'    if b is "Cancel" then return "{SENTINEL_CANCEL}"\n'
            '    if b is "OK" then return txt\n'
            '    if b is "Show" then\n'
            "      set isHidden to false\n"
            '    else if b is "Hide" then\n'
            "      set isHidden to true\n"
            "    end if\n"
            "  end repeat\n"
            "end run"
        )
    out = _osa_run(_osa_buttons(script), title, prompt)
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
        '    set r to display dialog p with title t buttons {"Cancel", b} default button b cancel button "Cancel" with icon caution'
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
    out = _osa_run(_osa_buttons(script), title, prompt, _button(ok_label))
    if out == SENTINEL_CANCEL:
        return False
    if out == SENTINEL_TIMEOUT:
        raise DialogTimeout(timeout)
    return out == _button(ok_label)


class _TkUnavailable(VaultKitError):
    """tkinter cannot be used here (module missing, no Tcl library, no display)."""


def _ensure_tcl_env():
    """A venv can hide the base interpreter's Tcl/Tk library dirs; point Tcl at them."""
    if os.environ.get("TCL_LIBRARY"):
        return
    base = getattr(sys, "base_prefix", sys.prefix)
    for ver in ("9.0", "8.6"):
        tcl = os.path.join(base, "lib", "tcl" + ver)
        if os.path.isfile(os.path.join(tcl, "init.tcl")):
            os.environ["TCL_LIBRARY"] = tcl
            tkd = os.path.join(base, "lib", "tk" + ver)
            if os.path.isdir(tkd):
                os.environ.setdefault("TK_LIBRARY", tkd)
            return


def _draw_eye(canvas, masked: bool, color: str = "#6e6e73"):
    """Line-drawn 24x24 eye icon: open eye when masked, eye with a slash when revealed."""
    canvas.delete("all")
    canvas.create_arc(2, 5, 22, 19, start=25, extent=130, style="arc", outline=color, width=1.5)
    canvas.create_arc(2, 5, 22, 19, start=205, extent=130, style="arc", outline=color, width=1.5)
    canvas.create_oval(9.3, 8.6, 14.7, 14.0, outline=color, width=1.5)
    if not masked:
        canvas.create_line(4, 19, 20, 5, fill=color, width=1.6)


def _set_window_icon(root, tk):
    """Set the dialog window icon from the embedded PNG; keep the image alive on success."""
    try:
        img = tk.PhotoImage(data=_ICON_PNG_B64)
        root.iconphoto(True, img)
        return img
    except Exception:
        return None


# Python's system stub on macOS can be 3.9 with Tk 8.5. Importing tkinter
# there succeeds, yet approval text may render blank. Check before Tk() or
# any sensitive command, not after a human sees a misleading popup.
MIN_PYTHON = (3, 10)
MIN_TK = (8, 6)


def _version_pair(value):
    m = re.match(r"^(\d+)\.(\d+)(?:\.|$)", str(value))
    return tuple(map(int, m.groups())) if m else (0, 0)


def _require_python_runtime():
    if tuple(sys.version_info[:2]) < MIN_PYTHON:
        raise VaultKitError("unsupported Python runtime; VaultKit requires Python 3.10+. Use the validated Python/Tk interpreter and run runtime-check; no approval window or command was started.")


def _require_tk_runtime(tk):
    if (_version_pair(getattr(tk, "TkVersion", "")) < MIN_TK or
            _version_pair(getattr(tk, "TclVersion", "")) < MIN_TK):
        # Deliberately not _TkUnavailable: never silently downgrade an obsolete
        # Tk approval window to another backend. Explicit safe fallback remains.
        raise VaultKitError("unsupported Tcl/Tk runtime; full approval UI requires Tcl/Tk 8.6+ (validated Tk 9 preferred). Use the validated interpreter and run runtime-check; no approval window was opened.")


def cmd_runtime_check(a):
    """No display, secret, file or human-input access. Versions are eligibility, not UI proof."""
    import importlib.metadata
    result = {"python": ".".join(map(str, sys.version_info[:3])), "executable": sys.executable,
              "tk": None, "tcl": None, "cryptography": None, "full_gui_eligible": False,
              "backend_requested": "osascript" if sys.platform == "darwin" and _dialog_backend() == "osascript" else "tk"}
    python_ok = tuple(sys.version_info[:2]) >= MIN_PYTHON
    try:
        import tkinter as tk
        result.update(tk=str(tk.TkVersion), tcl=str(tk.TclVersion))
        _require_tk_runtime(tk)
        tk_ok = True
    except Exception:
        tk_ok = False
    try:
        result["cryptography"] = importlib.metadata.version("cryptography")
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        crypto_ok = _version_pair(result["cryptography"]) >= (44, 0)
    except Exception:
        crypto_ok = False
    result["full_gui_eligible"] = python_ok and tk_ok and crypto_ok and result["backend_requested"] == "tk"
    print(json.dumps(result, ensure_ascii=False))
    if not result["full_gui_eligible"]:
        _diag(EXIT_ERROR, "runtime-check failed; use an explicit Python 3.10+, Tcl/Tk 8.6+ (validated Tk 9 preferred), cryptography>=44 interpreter; no GUI was opened")
        return EXIT_ERROR
    return 0


def _tk_dialog(title: str, prompt: str, hidden: bool = False, ok_label: str = "OK",
               timeout: int = 0, has_entry: bool = True, allow_copy: bool = True,
               expand_text: str = "", view_value: str | None = None, view_remask_seconds: int = 120, protected_ui: bool = False):
    """Tk dialog: text field with an inline eye icon (click to show/hide), Cancel / OK buttons.

    Returns the typed text (or True for a message box) on OK, None on cancel;
    raises DialogTimeout on timeout and _TkUnavailable when Tk cannot be used.
    allow_copy=False removes Copy / Cut (menu and shortcuts) and keeps only Paste /
    Select All, so a password cannot be (accidentally) left in the clipboard history.
    expand_text adds a 'Show full command' toggle with a read-only scrollable view of
    that text (collapsed by default; the window is clamped to the screen height).
    """
    _require_python_runtime()
    viewing = view_value is not None
    protected = viewing or protected_ui
    if viewing and (not hidden or not has_entry or allow_copy or expand_text or timeout != 0 or type(view_remask_seconds) is not int or not (view_remask_seconds == 0 or 15 <= view_remask_seconds <= 300)):
        raise VaultKitError('unsafe human-only view configuration')
    _ensure_tcl_env()
    try:
        import tkinter as tk
        import tkinter.font as tkfont
    except Exception as exc:
        raise _TkUnavailable(f"no usable GUI (tkinter): {exc}") from exc
    _require_tk_runtime(tk)
    try:
        root = tk.Tk()
    except Exception as exc:
        raise _TkUnavailable(f"cannot open a Tk window: {exc}") from exc
    bg, fg, border, focus = "#ffffff", "#1d1d1f", "#c7c7cc", "#0a84ff"
    try:
        # Validate both collapsed and expanded layouts before presenting any
        # approval control. Unsupported geometry must never become an approval.
        root.withdraw()
        screen_h = root.winfo_screenheight()
        screen_w = root.winfo_screenwidth()
        if screen_w < 640 or screen_h < 480:
            raise VaultKitError("display too small for safe approval (minimum 640x480); use a larger desktop")
        _icon = _set_window_icon(root, tk)
        root.title(title)
        root.configure(bg=bg)
        root.resizable(False, False)
        try:
            root.attributes("-topmost", True)
        except Exception:
            pass

        def _font(size):
            f = tkfont.nametofont("TkDefaultFont").copy()
            f.configure(size=size)
            return f

        state = {"value": None, "closed": False, "timed_out": False, "layout_error": False,
                 "callback_error": False, "protected_closed": False}
        timer = {"id": None}
        placed = {"geometry": None, "expanded_req": None}
        ent = None
        view_hide = {"id": None}

        def _protected_close():
            nonlocal view_value
            if state["protected_closed"]:
                return
            state["closed"] = True
            state["protected_closed"] = True
            failed = False
            # Hide first; even if one widget operation fails, independently
            # attempt each remaining cleanup, never report raw exception data.
            try:root.withdraw()
            except Exception:
                failed = True
                try:root.tk.call("wm","withdraw",root._w)
                except Exception:pass
            if ent is not None:
                for cleanup in (lambda:ent.config(show="•"), lambda:ent.config(state="normal"), lambda:ent.delete(0,"end")):
                    try:cleanup()
                    except Exception:failed = True
            view_value = None
            for pending in (timer,view_hide):
                if pending["id"] is not None:
                    try:root.after_cancel(pending["id"])
                    except Exception:failed = True
                    pending["id"] = None
            try:root.destroy()
            except Exception:
                failed = True
                try:root.tk.call("destroy",root._w)
                except Exception:
                    try:root.quit()
                    except Exception:pass
            if failed:
                state["callback_error"] = True
                state["value"] = None

        if protected:
            def _private_callback_failure(_type, _value, _traceback):
                # Tk's default handler prints exception repr and traceback.
                # A backend can include a secret in either; do not inspect,
                # format or propagate them, even after a deliberate copy.
                state["callback_error"] = True
                state["value"] = None
                _protected_close()
            root.report_callback_exception = _private_callback_failure

        def _ok(event=None):
            if state["closed"]:
                return
            # Recheck after a screen/DPI change, before reading any typed
            # credential (also used by Return and Save confirmation).
            try:
                root.update_idletasks()
                safe = not state["closed"] and _layout_fits(approval=True)
            except Exception:
                safe = False
            if not safe:
                if not state["closed"]:
                    state["layout_error"] = True
                    _cancel()
                return
            state["value"] = True if viewing else (ent.get() if ent is not None else True)
            state["closed"] = True
            if protected:
                _protected_close();return
            if timer["id"] is not None:
                try:
                    root.after_cancel(timer["id"])
                except Exception:
                    pass
            root.destroy()

        def _cancel(event=None):
            if state["closed"]:
                return
            state["closed"] = True
            if protected:
                _protected_close();return
            if timer["id"] is not None:
                try:
                    root.after_cancel(timer["id"])
                except Exception:
                    pass
            root.destroy()

        def _on_timeout():
            if state["closed"]:
                return
            state["timed_out"] = True
            state["closed"] = True
            if protected:
                _protected_close();return
            root.destroy()

        w = min(500, screen_w - 40)
        max_h = max(200, screen_h - 80)
        body = tk.Frame(root, bg=bg, padx=20, pady=16)
        body.pack(fill="both", expand=True)
        label_font = _font(13)
        prompt = _fit_path_lines(prompt, label_font.measure, w - 54)
        label = tk.Label(body, text=prompt, justify="left", anchor="w", bg=bg, fg=fg,
                         wraplength=w - 50, font=label_font)
        # Keep the input and approval buttons visible on small displays. A long
        # prompt is still complete, in a read-only vertically scrollable box.
        # Reserve room for an expanded command rather than cutting the window.
        reserve = 340 if expand_text else 150
        prompt_budget = max(60, max_h - reserve)
        if label.winfo_reqheight() > prompt_budget:
            label.destroy()
            scroll_prompt = tk.Frame(body, bg=bg)
            scroll_prompt.pack(fill="x")
            prompt_lines = max(2, (prompt_budget - 16) // max(1, label_font.metrics("linespace")))
            prompt_text = tk.Text(scroll_prompt, height=prompt_lines, width=1, wrap="word",
                                  font=label_font, bd=1, relief="solid", bg=bg, fg=fg, padx=5, pady=4)
            prompt_sb = tk.Scrollbar(scroll_prompt, orient="vertical", command=prompt_text.yview)
            prompt_text.configure(yscrollcommand=prompt_sb.set)
            prompt_text.insert("1.0", prompt)
            prompt_text.configure(state="disabled")
            prompt_sb.pack(side="right", fill="y")
            prompt_text.pack(side="left", fill="both", expand=True)
        else:
            label.pack(fill="x")

        ent = None
        if has_entry:
            box = tk.Frame(body, bg="#ffffff", highlightthickness=1,
                           highlightbackground=border, highlightcolor=focus)
            box.pack(fill="x", pady=(14, 4))
            ent = tk.Entry(box, bd=0, highlightthickness=0, relief="flat", bg="#ffffff",
                           fg=fg, insertbackground=fg, font=_font(15),
                           show="•" if hidden else "", exportselection=False)
            ent.pack(side="left", fill="x", expand=True, ipady=8, padx=(10, 0))
            if viewing:
                ent.insert(0, view_value)
                ent.config(state="readonly", readonlybackground="#ffffff")
                scroll = tk.Scrollbar(body, orient="horizontal", command=ent.xview)
                ent.configure(xscrollcommand=scroll.set)
                scroll.pack(fill="x")


            # Clipboard support: standard shortcuts (Cmd/Ctrl+C/V/X/A) plus a
            # right-click menu. Tk's Entry class bindings implement
            # <<Cut>>/<<Copy>>/<<Paste>> on every platform. With allow_copy=False
            # (masked password fields) Cut / Copy are removed from the menu and
            # their shortcuts are swallowed, so the value stays out of the clipboard.
            if viewing:
                # No copy, cut, paste, primary-selection export, context
                # menu or selection drag for a prefilled human-only value.
                def _no_transfer(event=None):return "break"
                for _seq in ("<<Copy>>", "<<Cut>>", "<<Paste>>", "<<PasteSelection>>",
                             "<Control-c>", "<Control-C>", "<Command-c>", "<Command-C>",
                             "<Control-x>", "<Control-X>", "<Command-x>", "<Command-X>",
                             "<Control-v>", "<Control-V>", "<Command-v>", "<Command-V>",
                             "<Control-Insert>", "<Shift-Insert>", "<Shift-Delete>",
                             "<Control-a>", "<Control-A>", "<Command-a>", "<Command-A>",
                             "<Button-2>", "<Button-3>", "<Control-Button-1>",
                             "<B1-Motion>", "<Double-Button-1>", "<Triple-Button-1>"):
                    ent.bind(_seq, _no_transfer)
            else:
                menu = tk.Menu(ent, tearoff=0)
                if allow_copy:
                    menu.add_command(label=_ui("Cut","剪切"), command=lambda: ent.event_generate("<<Cut>>"))
                    menu.add_command(label=_ui("Copy","复制"), command=lambda: ent.event_generate("<<Copy>>"))
                menu.add_command(label=_ui("Paste","粘贴"), command=lambda: ent.event_generate("<<Paste>>"))
                menu.add_separator()
                menu.add_command(label=_ui("Select All","全选"), command=lambda: (ent.selection_range(0, "end"), ent.icursor("end")))
                if not allow_copy:
                    def _no_copy(event=None):
                        return "break"
                    for _seq in ("<<Copy>>", "<<Cut>>", "<Control-c>", "<Control-C>", "<Control-x>", "<Control-X>",
                                 "<Command-c>", "<Command-C>", "<Command-x>", "<Command-X>"):
                        ent.bind(_seq, _no_copy)

                def _popup(event):
                    ent.focus_set()
                    try:
                        menu.tk_popup(event.x_root, event.y_root)
                    finally:
                        try:
                            menu.grab_release()
                        except Exception:
                            pass
                    return "break"

                for _seq in ("<Button-2>", "<Button-3>", "<Control-Button-1>"):
                    ent.bind(_seq, _popup)

                def _select_all(event=None):
                    ent.selection_range(0, "end")
                    ent.icursor("end")
                    return "break"

                ent.bind("<Control-a>", _select_all)
                ent.bind("<Command-a>", _select_all)

            if hidden:
                eye = tk.Canvas(box, width=24, height=24, bg="#ffffff", highlightthickness=0,
                                cursor="hand2")
                eye.pack(side="right", padx=(2, 9), pady=6, anchor="center")

                def _hide_view(event=None):
                    if not viewing or state["closed"]:
                        return
                    if view_hide["id"] is not None:
                        try:root.after_cancel(view_hide["id"])
                        except Exception:pass
                    view_hide["id"] = None
                    ent.config(show="•")
                    _draw_eye(eye, masked=True)

                def _toggle(event=None):
                    now_masked = bool(ent.cget("show"))
                    if viewing:
                        if not now_masked:
                            _hide_view();return
                        try:
                            root.update_idletasks()
                            safe = _layout_fits(approval=True)
                        except Exception:
                            safe = False
                        if not safe:
                            state["layout_error"] = True
                            _cancel();return
                        ent.config(show="")
                        _draw_eye(eye, masked=False)
                        if view_remask_seconds:
                            view_hide["id"] = root.after(view_remask_seconds * 1000, _hide_view)
                    else:
                        ent.config(show="" if now_masked else "•")
                        _draw_eye(eye, masked=not now_masked)
                    ent.focus_set()

                eye.bind("<Button-1>", _toggle)
                _draw_eye(eye, masked=True)

            def _focus_in(event=None):
                box.config(highlightbackground=focus)

            def _focus_out(event=None):
                box.config(highlightbackground=border)
                if viewing:_hide_view()

            ent.bind("<FocusIn>", _focus_in)
            ent.bind("<FocusOut>", _focus_out)

        exp_btn = exp_holder = None
        if expand_text:
            exp_btn = tk.Button(body, bd=0, relief="flat", highlightthickness=0, bg=bg, fg=focus,
                                activeforeground=focus, cursor="hand2", font=_font(12),
                                text=_ui(f"▸ Show full command ({len(expand_text)} chars)", f"▸ 查看完整命令（{len(expand_text)} 字符）"))
            exp_btn.pack(anchor="w", pady=(8, 0))
            exp_holder = tk.Frame(body, bg=bg)
            exp_txt = tk.Text(exp_holder, height=7, width=1, wrap="word", font=_font(11),
                              bd=1, relief="solid", bg="#ffffff", fg=fg, padx=8, pady=6)
            exp_sb = tk.Scrollbar(exp_holder, orient="vertical", command=exp_txt.yview)
            exp_txt.configure(yscrollcommand=exp_sb.set)
            exp_txt.insert("1.0", expand_text)
            exp_txt.configure(state="disabled")
            exp_sb.pack(side="right", fill="y")
            exp_txt.pack(side="left", fill="both", expand=True)

        bar = tk.Frame(body, bg=bg)
        bar.pack(fill="x", pady=(12, 0))
        tk.Button(bar, text=_button(ok_label), width=9, font=_font(13), command=_ok).pack(side="right")
        tk.Button(bar, text=_button("Cancel"), width=9, font=_font(13), command=_cancel).pack(
            side="right", padx=(0, 10))
        if viewing:
            copy_status = tk.Label(body, text=_ui("Copy is optional. Clipboard/history may retain the value.","复制为主动操作。系统剪贴板及历史可能保留该值。"), bg=bg, fg=fg, anchor="w", justify="left",
                                   wraplength=w-50,font=_font(11))
            copy_status.pack(fill="x", pady=(4,0), before=bar)
            def _copy_view():
                if state["closed"] or view_value is None:return
                try:
                    root.update_idletasks()
                    safe = _layout_fits(approval=True)
                except Exception:
                    safe = False
                if not safe:
                    state["layout_error"] = True
                    _cancel();return
                try:
                    # Only the explicit local button may transfer the value.
                    # The OS/clipboard manager may retain it after closing.
                    root.clipboard_clear()
                    root.clipboard_append(view_value)
                    copy_status.config(text=_ui("Copied. Clipboard and history may retain the value.","已复制。系统剪贴板及历史记录可能保留该值。"))
                except Exception:
                    copy_status.config(text=_ui("Clipboard operation failed; copy not confirmed.","剪贴板操作失败，未确认复制。"))
            tk.Button(body, text=_ui("Copy password","复制密码"), width=16, font=_font(13), command=_copy_view).pack(anchor="w", before=bar)

        root.bind("<Return>", _ok)
        root.bind("<Escape>", _cancel)
        if viewing:
            root.bind("<Unmap>", _hide_view)
            root.bind("<Configure>", _hide_view)
        root.protocol("WM_DELETE_WINDOW", _cancel)
        if timeout:
            timer["id"] = root.after(int(timeout) * 1000, _on_timeout)

        def _layout_fits(*, approval=False):
            # Tk reports the current effective desktop dimensions. Never
            # authorize using only the snapshot taken before the dialog mapped.
            try:
                cw, ch = root.winfo_screenwidth(), root.winfo_screenheight()
                if cw < 640 or ch < 480:
                    return False
                req_w, req_h = root.winfo_reqwidth(), max(root.winfo_reqheight(), 140)
                if req_w > min(w, cw - 40) or req_h > ch - 80:
                    return False
                if approval:
                    # The full command must still be available when collapsed.
                    if placed["expanded_req"] is not None:
                        ew, eh = placed["expanded_req"]
                        if ew > min(w, cw - 40) or eh > ch - 80:
                            return False
                    actual = placed["geometry"]
                    if root.winfo_ismapped():
                        actual = (root.winfo_width(), root.winfo_height(),
                                  root.winfo_x(), root.winfo_y())
                    if actual is None:
                        return False
                    aw, ah, ax, ay = actual
                    if (req_w > aw or req_h > ah or aw > cw - 40 or ah > ch - 80
                            or ax < 0 or ay < 0 or ax + aw > cw or ay + ah > ch):
                        return False
                return True
            except Exception:
                return False
        def _place(hh, xx, yy):
            root.geometry(f"{w}x{hh}+{xx}+{yy}")
            placed["geometry"] = (w, hh, xx, yy)
        no_layout = "dialog contents cannot fit safely on this display; no approval shown"
        root.update_idletasks()
        if not _layout_fits():
            raise VaultKitError(no_layout)
        x = max(0, (screen_w - w) // 2)
        y = max(0, (screen_h - max(root.winfo_reqheight(), 140)) // 3)
        _place(max(root.winfo_reqheight(), 140), x, y)

        if exp_btn is not None:
            exp_state = {"open": False}

            def _toggle_full(event=None):
                if exp_state["open"]:
                    exp_holder.pack_forget()
                    exp_btn.config(text=_ui(f"▸ Show full command ({len(expand_text)} chars)", f"▸ 查看完整命令（{len(expand_text)} 字符）"))
                else:
                    exp_holder.pack(fill="both", expand=False, pady=(6, 0), before=bar)
                    exp_btn.config(text=_ui("▾ Hide full command","▾ 收起完整命令"))
                exp_state["open"] = not exp_state["open"]
                root.update_idletasks()
                if not _layout_fits():
                    state["layout_error"] = True
                    _cancel()
                    return
                hh = max(root.winfo_reqheight(), 140)
                if exp_state["open"]:
                    placed["expanded_req"] = (root.winfo_reqwidth(), hh)
                cw, ch = root.winfo_screenwidth(), root.winfo_screenheight()
                xx = max(0, (cw - w) // 2)
                yy = max(0, min(y, ch - hh - 40))
                _place(hh, xx, yy)

            exp_btn.config(command=_toggle_full)
            # Probe the expanded layout while still withdrawn; an OK button
            # must not be made available if the full command cannot fit.
            exp_holder.pack(fill="both", expand=False, pady=(6, 0), before=bar)
            root.update_idletasks()
            if not _layout_fits():
                raise VaultKitError(no_layout)
            placed["expanded_req"] = (root.winfo_reqwidth(), max(root.winfo_reqheight(), 140))
            exp_holder.pack_forget()
            root.update_idletasks()
        if not _layout_fits(approval=True):
            raise VaultKitError(no_layout)
        root.deiconify()
        root.lift()
        root.focus_force()
        if ent is not None:
            ent.focus_set()
        root.grab_set()
        root.wait_window(root)
        if state["callback_error"]:
            raise VaultKitError("private dialog failed safely; if Copy was used, clipboard/history may retain the value")
        if state["layout_error"]:
            raise VaultKitError("dialog contents cannot fit safely on this display; no approval granted")
        if state["timed_out"]:
            raise DialogTimeout(timeout)
        return state["value"]
    finally:
        cleaned = False
        if protected:
            try:
                _protected_close()
                cleaned = True
            except Exception:
                pass
        if not cleaned:
            try:
                root.destroy()
            except Exception:
                pass


def _dialog_backend() -> str:
    return (os.environ.get("VAULTKIT_DIALOG_BACKEND") or "").strip().lower()


def dialog_ask(title: str, prompt: str, hidden: bool = False, timeout: int = 0, expand_text: str = ""):
    """One text field. Returns the typed string, or None if the human cancelled.

    macOS: a small Tk window with an inline eye icon when tkinter is usable,
    otherwise the built-in AppleScript dialog (text Show/Hide buttons; no expand view).
    expand_text is shown behind a 'Show full command' toggle in the Tk dialog. If the
    preview was truncated and the backend cannot show expand_text (AppleScript fallback),
    VaultKit refuses to ask for authorization instead of showing an incomplete command.
    """
    no_full = ("refusing to authorize: the command preview is truncated and this dialog backend "
               "cannot show the full command (the AppleScript fallback has no expandable view); "
               "use a session where the Tk dialog is available")
    if sys.platform == "darwin" and _dialog_backend() == "osascript":
        if expand_text:
            raise VaultKitError(no_full)
        return _osascript_ask(title, prompt, hidden=hidden, timeout=timeout)
    try:
        return _tk_dialog(title, prompt, hidden=hidden, ok_label="OK", timeout=timeout,
                          has_entry=True, allow_copy=not hidden, expand_text=expand_text)
    except _TkUnavailable:
        if sys.platform != "darwin":
            raise
        if expand_text:
            raise VaultKitError(no_full)
        return _osascript_ask(title, prompt, hidden=hidden, timeout=timeout)


def dialog_confirm(title: str, prompt: str, ok_label: str = "Save", timeout: int = 0) -> bool:
    """Message with Cancel / ok_label buttons. True only when ok_label is clicked."""
    if sys.platform == "darwin" and _dialog_backend() == "osascript":
        return bool(_osascript_confirm(title, prompt, ok_label=ok_label, timeout=timeout))
    try:
        return _tk_dialog(title, prompt, ok_label=ok_label, timeout=timeout, has_entry=False) is True
    except _TkUnavailable:
        if sys.platform != "darwin":
            raise
        return bool(_osascript_confirm(title, prompt, ok_label=ok_label, timeout=timeout))


def _dlg_title(what: str, step: int = 0, total: int = 0) -> str:
    label = _ui(what, {"Capture":"录入凭据","Encrypt":"设置主密码","Confirm":"确认保存","One-time input":"一次性输入"}.get(what,what))
    return f"VaultKit · {label} — {_step(step,total)}" if step and total else f"VaultKit · {label}"


def _dlg_body(*lines: str) -> str:
    return "\n".join(x for x in lines if x)


def _one_line(text, limit: int = 120) -> str:
    """Make caller-supplied text safe for a dialog line.

    Every character in Unicode category Cc (control), Cf (format: bidi overrides, zero-width
    joiners, soft hyphen, ...), Zl (line separator) or Zp (paragraph separator) becomes a
    space, runs of whitespace collapse to one space, and the result is capped at `limit`
    characters (with a trailing ellipsis). So no input can start a new dialog line, flip
    text direction, or hide characters.
    """
    s = "".join(" " if unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp") else ch
                for ch in str(text or ""))
    s = re.sub(r"\s+", " ", s).strip()
    return s if len(s) <= limit else s[: limit - 1].rstrip() + "…"


def _diag(code: int, message: str) -> None:
    """Machine-readable failure line for VaultKit's own (200+) exit codes."""
    print(f"vaultkit-error: {code} — {message}", file=sys.stderr)


def _child_exit_line(rc: int) -> None:
    """Machine-readable line printed whenever the exec child actually ran."""
    print(f"vaultkit-child-exit: {rc} (the command ran; this is the command's own exit code)",
          file=sys.stderr)


def _short_path(p: str, limit: int = 46) -> str:
    """Shorten a long path / file name in the middle with an ellipsis to fit `limit` chars.

    Paths are cut at folder boundaries (whole pieces dropped around the ellipsis) so a
    folder name or date is never cut in half; a single long name with no separator
    falls back to a plain middle cut.
    """
    if len(p) <= limit:
        return p
    parts = [x for x in re.split(r"(?<=[/\\])", p) if x]
    if len(parts) >= 3:
        budget = limit - 1
        best = None
        for k in (2, 1):            # keep the last folder plus its parent when they fit
            if k >= len(parts):
                continue
            j = len(parts) - k
            tail = "".join(parts[j:])
            prev = parts[j - 1]
            sep = prev[-1] if prev and prev[-1] in "/\\" else ""
            room = budget - len(tail) - len(sep)
            if room <= 0:
                continue
            for i in range(1, j):
                head = "".join(parts[:i])
                if len(head) > room:
                    break
                cand = head + "…" + sep + tail
                score = (i + k, len(cand))
                if best is None or score > best[0]:
                    best = (score, cand)
        if best:
            return best[1]
    keep = limit - 1
    head = keep // 3
    return p[:head] + "…" + p[-(keep - head):]


def _drop_head_part(a: str) -> str:
    """Drop the last path piece of A at a separator (keeping the separator); else all of A."""
    a2 = a.rstrip("/\\")
    cut = max(a2.rfind("/"), a2.rfind("\\"))
    if cut > 0:
        return a[:cut + 1]
    return ""


def _drop_tail_part(b: str) -> str:
    """Drop the first path piece of B up to a separator (keeping the separator); else one char."""
    cuts = [i for i in (b.find("/"), b.find("\\")) if i >= 0]
    if cuts:
        i = min(cuts)
        if i > 0:
            return b[i:]
        nxt = [j for j in (b.find("/", 1), b.find("\\", 1)) if j > 0]
        if nxt:
            return b[min(nxt):]
    return b[1:]


def _fit_path_lines(prompt: str, measure, max_px: int) -> str:
    """Keep a path value on the same line as its 'file' / 'folder' label.

    measure(text) returns the pixel width in the dialog font. When a whole line is
    wider than max_px, widen the middle ellipsis until the line fits -- a soft wrap
    would push the value onto the next line and drop its indentation. Trimming goes
    whole path pieces at a time (at '/' / '\\', alternating head and tail) so the
    ellipsis lands between folder names instead of cutting a name or a date in half.
    """
    tags = ("  file    : ", "  folder  : ", "文件：", "目录：")
    out = []
    for line in prompt.split("\n"):
        for tag in tags:
            if line.startswith(tag) and measure(line) > max_px:
                head, body = tag, line[len(tag):]
                if "…" in body:
                    a, _, b = body.partition("…")
                else:
                    mid = len(body) // 2
                    a, b = body[:mid], body[mid:]
                while (a or b) and measure(head + a + "…" + b) > max_px:
                    a_break = bool(a) and ("/" in a or "\\" in a)
                    b_break = bool(b) and ("/" in b or "\\" in b)
                    if a_break and b_break:
                        # both sides can drop a whole folder piece: drop the cheaper one
                        # (the result that stays wider), so a tight budget does not throw
                        # away the date / folder name when shortening the head was enough
                        best = None
                        for ca, cb in ((a, _drop_tail_part(b)), (_drop_head_part(a), b)):
                            if (ca, cb) == (a, b):
                                continue
                            key = (measure(head + ca + "…" + cb), ca != a)
                            if best is None or key > best[0]:
                                best = (key, ca, cb)
                        if best is None:
                            break
                        a, b = best[1], best[2]
                    elif a_break:
                        na = _drop_head_part(a)
                        if na == a:
                            break
                        a = na
                    elif b_break:
                        nb = _drop_tail_part(b)
                        if nb == b:
                            break
                        b = nb
                    elif a and b:
                        # single long names with no separator: trim the longer side by a char
                        if len(a) >= len(b):
                            a = a[:-1]
                        else:
                            b = b[1:]
                    elif a:
                        a = a[:-1]
                    else:
                        b = b[1:]
                line = head + a + "…" + b
                break
        out.append(line)
    return "\n".join(out)


def ask_new_password(requester: str = "", timeout: int = 0, step: int = 0, total: int = 0):
    """Set a new master password (>= 8 chars, typed twice). Retries inside the dialog; None on cancel."""
    notice = ""
    requester = _one_line(requester, 60)
    head = [_step(step,total) if step and total else "",
            _requester_label(requester)]
    while True:
        prompt = _dlg_body(
            *head, notice,
            _ui("Choose the master password that will lock this ciphertext (at least 8 characters).","设置加密主密码（输入 1/2，至少 8 个字符），不是该服务的登录密码。"),
            _ui("It is never stored: if it is lost, the ciphertext cannot be recovered.","主密码不会被保存；丢失后无法恢复密文。"),
        )
        pw = dialog_ask(_dlg_title("Encrypt", step, total), prompt, hidden=True, timeout=timeout)
        if pw is None:
            return None
        if len(pw) < 8:
            notice = _ui("That password was shorter than 8 characters — please choose another.","主密码不足 8 个字符，请重新设置。")
            continue
        prompt2 = _dlg_body(*head, _ui("Type the same master password again to confirm.","确认加密主密码（输入 2/2），请再次输入相同密码。"))
        pw2 = dialog_ask(_dlg_title("Encrypt", step, total), prompt2, hidden=True, timeout=timeout)
        if pw2 is None:
            return None
        if pw2 != pw:
            notice = _ui("The two entries did not match — please start over.","两次主密码不一致，请重新设置。")
            continue
        return pw


def ask_unlock_decrypt(env: dict, requester: str = "", timeout: int = 0, attempts: int = DIALOG_ATTEMPTS,
                       purpose: str = "", target: str = "", expand_text: str = "", *, tk_only: bool = False):
    """Ask for the master password until it decrypts env. None on cancel; raises BadPassword after attempts.

    Shows why the unlock is requested: purpose (for exec, the --label), the command about to
    be run (target), and marks both as self-reported by the requester -- caller-supplied text
    is forced to one line and capped so it cannot forge extra dialog lines.
    """
    notice = ""
    requester = _one_line(requester, 60)
    purpose = _one_line(purpose, 160)
    # target comes already escaped and bounded from _exec_view(); do not re-collapse its
    # spaces or cap it here -- that would silently cut the preview again.
    head = [_requester_label(requester),
            _ui(f"Purpose (self-reported by requester): {purpose}",f"用途（申请方自行申报）：{purpose}") if purpose else "",
            _ui(f"Will run: {target}",f"将执行：{target}") if target else ""]
    for i in range(attempts):
        prompt = _dlg_body(*head, notice, _ui(f"Enter the master password to unlock {env['cred_id']}.",f"请输入凭据 {env['cred_id']} 的解密主密码（不是服务登录密码）。"))
        if tk_only:
            pw = _tk_dialog(_ui("VaultKit · Unlock","VaultKit · 解锁凭据"), prompt, hidden=True, timeout=timeout, allow_copy=False, expand_text=expand_text, protected_ui=True)
        else:
            pw = dialog_ask(_ui("VaultKit · Unlock","VaultKit · 解锁凭据"), prompt, hidden=True, timeout=timeout, expand_text=expand_text)
        if pw is None:
            return None
        try:
            return decrypt_envelope(env, pw)
        except BadPassword:
            notice = _ui(f"Wrong password (attempt {i + 1} of {attempts}) — try again, or click Cancel.",f"主密码错误（第 {i + 1}/{attempts} 次），请重试或取消。")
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


def _read_pfile(path: str) -> str:
    """Test-only file channel (same purpose as --pass-fd, for platforms where extra fds cannot be passed)."""
    try:
        with open(path, encoding="utf-8") as f:
            line = f.readline()
    except OSError as exc:
        raise VaultKitError(f"failed to read --pass-file: {exc}") from exc
    if not line:
        raise VaultKitError("--pass-file did not yield a password line")
    return line.rstrip("\r\n")


def _read_values_file(path: str, count: int) -> list[str]:
    try:
        with open(path, encoding="utf-8") as f:
            lines = f.read().splitlines()
    except OSError as exc:
        raise VaultKitError(f"failed to read --values-file: {exc}") from exc
    if len(lines) < count:
        raise VaultKitError(f"--values-file did not yield enough lines (need {count})")
    return lines[:count]


def _has_pass_channel(a) -> bool:
    return getattr(a, "pass_fd", None) is not None or bool(getattr(a, "pass_file", None))


def _read_password(a) -> str:
    if getattr(a, "pass_fd", None) is not None:
        return _read_pfd(a.pass_fd)
    return _read_pfile(a.pass_file)


def _has_values_channel(a) -> bool:
    return getattr(a, "values_fd", None) is not None or bool(getattr(a, "values_file", None))


def _read_values(a, count: int) -> list[str]:
    if getattr(a, "values_fd", None) is not None:
        return _read_values_fd(a.values_fd, count)
    return _read_values_file(a.values_file, count)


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
    if _has_pass_channel(a):
        pw = _read_password(a)
    else:
        pw = ask_new_password(requester=getattr(a, "requester", "") or "", timeout=_timeout(a))
        if pw is None:
            _diag(EXIT_CANCELLED, "Cancelled. Nothing was saved and no command was started.")
            return EXIT_CANCELLED
    text = encrypt_bytes(a.id, pw, data)
    out = Path(a.out)
    if out.exists():
        raise VaultKitError(f"target already exists, refusing to overwrite: {out} (rename or move it first)")
    out.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(out, "xb") as f:   # LF-only bytes on every OS (no CRLF translation)
            f.write(text.encode("utf-8"))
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
    if _has_pass_channel(a):
        data = decrypt_envelope(env, _read_password(a))
    else:
        data = ask_unlock_decrypt(env, requester=getattr(a, "requester", "") or "", timeout=_timeout(a),
                                  purpose=_ui("unseal: print the decrypted record to stdout","解密：将完整明文记录输出到标准输出（调用方可读取）"))
        if data is None:
            _diag(EXIT_CANCELLED, "Cancelled. Nothing was saved and no command was started.")
            return EXIT_CANCELLED
    out = getattr(sys.stdout, "buffer", None)
    if out is None:
        sys.stdout.write(data.decode("utf-8", errors="replace"))
    else:
        out.write(data)
        out.flush()
    return 0


def cmd_reveal(a) -> int:
    """Human-only local graphical view; never export a decrypted record."""
    timeout = _timeout(a)
    remask = a.remask_seconds
    if not 1 <= timeout <= 300 or not (remask == 0 or 15 <= remask <= 300):
        raise VaultKitError("reveal requires unlock timeout 1..300 and re-mask 0 or 15..300 seconds")
    if a.cipher == "-" or _dialog_backend() not in ("", "tk"):
        raise VaultKitError("reveal requires a local ciphertext file and safe Tk graphical backend")
    if any(os.environ.get(k) for k in ("SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY")):
        raise VaultKitError("reveal requires a local desktop session, not SSH")
    if sys.platform not in ("darwin", "win32") and not re.fullmatch(r"(?:unix)?:[0-9]+(?:\.[0-9]+)?", os.environ.get("DISPLAY", "")):
        raise VaultKitError("reveal requires a local graphical desktop session")
    try:
        env = parse_envelope(_read_cipher_text(a.cipher))
        data = ask_unlock_decrypt(env, requester=getattr(a, "requester", "") or "", timeout=timeout,
                                  purpose=_ui("human-only local view; no stdout or command; clipboard only if you click Copy","仅本人在本地窗口查看；不输出、不执行命令，仅主动点击复制才进入剪贴板"), tk_only=True)
        if data is None:
            _diag(EXIT_CANCELLED, "Cancelled. Nothing was displayed or exported.")
            return EXIT_CANCELLED
        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:raise ValueError("ambiguous record")
                result[key] = value
            return result
        record = json.loads(data.decode("utf-8"), object_pairs_hook=unique)
        value = record.get("secret") if isinstance(record, dict) else None
        # Entry is an exact one-line viewer, not a lossy renderer for hidden
        # control/bidi/newline characters. Do not silently transform values.
        if not isinstance(value, str) or not value or len(value)>4096 or any(unicodedata.category(ch) in {"Cc","Cf","Cs","Zl","Zp"} for ch in value):
            raise VaultKitError("stored value cannot be safely shown in a single-line graphical field")
        data = record = None
        prompt = _dlg_body(_ui(f"Credential: {env['cred_id']}",f"凭据编号：{env['cred_id']}"),
                           _ui("Click the eye when safe. Focus loss hides the value; the window stays open until you close it.","确认周围安全后点击眼睛查看。失焦自动遮盖，窗口由你决定何时关闭。"),
                           _ui(f"Auto-mask after {remask} seconds; reveal again anytime." if remask else "Timed masking disabled.",f"{remask} 秒后自动遮盖，可随时再次查看。" if remask else "已关闭定时遮盖。"),
                           _ui("Copy only if you choose: OS clipboard/history may retain it after closing. Scroll if needed.","仅主动点击复制才进入系统剪贴板；关闭后历史记录仍可能保留。长值可横向滚动。"))
        result = _tk_dialog(_ui("VaultKit · Private view","VaultKit · 私密查看"), prompt, hidden=True, ok_label="Close", timeout=0, allow_copy=False, view_value=value, view_remask_seconds=remask)
        value = None
        if result is not True:
            _diag(EXIT_CANCELLED, "Private view closed; if Copy was used, clipboard/history may retain the value.")
            return EXIT_CANCELLED
        return 0
    except DialogTimeout as exc:
        raise DialogTimeout(exc.seconds) from None
    except BadPassword:
        raise BadPassword("wrong password, or the ciphertext was modified") from None
    except KeyboardInterrupt:
        raise
    except Exception:
        # Tk/JSON exceptions must not echo a decrypted value, even if an
        # unexpected backend embeds it in an exception message.
        raise VaultKitError("safe local private view unavailable; if Copy was used, clipboard/history may retain the value") from None


def cmd_capture(a) -> int:
    """Dialog wizard: values first, master password next, confirm page last; then seal in memory."""
    out = Path(a.out)
    if out.exists():
        raise VaultKitError(f"target already exists, refusing to overwrite: {out} (rename or move it first)")
    timeout = _timeout(a)
    requester = _one_line(getattr(a, "requester", "") or "", 60)
    hint = _one_line(getattr(a, "hint", "") or "", 120)
    where = f" ({_one_line(a.system, 40)})" if a.system else ""
    username = a.username or None
    need_user = bool(a.ask_username) and username is None
    use_dialog_values = not _has_values_channel(a)
    use_dialog_pw = not _has_pass_channel(a)
    confirm_page = use_dialog_values and use_dialog_pw
    total = 0
    if use_dialog_values:
        total = (1 if need_user else 0) + 1 + (1 if use_dialog_pw else 0) + (1 if confirm_page else 0)
    step = 0
    head = [_requester_label(requester)]

    if use_dialog_values:
        if need_user:
            step += 1
            notice = ""
            while True:
                prompt = _dlg_body(
                    _step(step,total), *head, notice,
                    _ui(f"Enter the username for {a.id}{where}.",f"请输入凭据 {a.id}{where} 的用户名。"),
                    _ui("It is stored as plain metadata (not a secret). Leave it empty if there is none.","用户名作为普通信息保存（不属于秘密）；没有可留空。"),
                )
                u = dialog_ask(_dlg_title("Capture", step, total), prompt, hidden=False, timeout=timeout)
                if u is None:
                    _diag(EXIT_CANCELLED, "Cancelled. Nothing was saved and no command was started.")
                    return EXIT_CANCELLED
                username = u.strip() or None
                break
        step += 1
        notice = ""
        while True:
            prompt = _dlg_body(
                _step(step,total), *head, notice,
                _ui(f"Enter the secret for {a.id}{where}.",f"请输入凭据 {a.id}{where} 的凭据值（服务密码、API 密钥等），不是加密主密码。"),
                _ui(hint,f"输入提示：{hint}") if hint else "",
                _ui("It goes straight into the encrypted record — never printed, never shown to the agent.","凭据值直接加密保存，不会打印，也不会显示给 Agent。"),
            )
            secret = dialog_ask(_dlg_title("Capture", step, total), prompt, hidden=True, timeout=timeout)
            if secret is None:
                _diag(EXIT_CANCELLED, "Cancelled. Nothing was saved and no command was started.")
                return EXIT_CANCELLED
            if secret == "":
                notice = _ui("The secret was empty — nothing captured yet. Please enter it again.","凭据值为空，尚未录入，请重新输入。")
                continue
            break
    else:
        vals = _read_values(a, (1 if need_user else 0) + 1)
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
            _diag(EXIT_CANCELLED, "Cancelled. Nothing was saved and no command was started.")
            return EXIT_CANCELLED
    else:
        pw = _read_password(a)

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
    full_sha = hashlib.sha256(text_bytes).hexdigest()
    fp = full_sha[:16]

    if confirm_page:
        step += 1
        summary = _dlg_body(
            _step(step,total), *head,
            _ui("Save this credential?","确认保存此凭据？"),
            _ui(f"  cred_id : {a.id}",f"凭据编号：{a.id}"),
            _ui(f"  system  : {a.system or '-'}",f"服务：{a.system or '-'}"),
            _ui(f"  kind    : {a.kind}",f"类型：{a.kind}"),
            _ui(f"  username: {username or '(none)'}",f"用户名：{username or '（无）'}"),
            _ui(f"  secret  : hidden, {len(secret)} characters",f"凭据值：已隐藏（{len(secret)} 个字符）"),
            _ui(f"  file    : {_short_path(out.name)}",f"文件：{_short_path(out.name)}"),
            _ui(f"  folder  : {_short_path(str(out.parent))}",f"目录：{_short_path(str(out.parent))}"),
            _ui(f"  size    : {len(text_bytes)} bytes   sha256: {fp}",f"密文：{len(text_bytes)} 字节 · SHA-256：{fp}"),
            _ui("Cancel discards it; nothing is written.","点击取消将放弃此次录入，不写入任何文件。"),
        )
        if not dialog_confirm(_dlg_title("Confirm", step, total), summary, ok_label="Save", timeout=timeout):
            _diag(EXIT_CANCELLED, "Cancelled. Nothing was saved and no command was started.")
            return EXIT_CANCELLED

    out.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(out, "xb") as f:   # LF-only bytes on every OS (no CRLF translation)
            f.write(text.encode("utf-8"))
    except FileExistsError as exc:
        raise VaultKitError(f"target already exists, refusing to overwrite: {out}") from exc
    try:
        os.chmod(out, 0o600)
    except OSError:
        pass
    if getattr(a, "json", False):
        print(json.dumps({
            "cred_id": a.id, "system": a.system or None, "kind": a.kind, "username": username,
            "path": str(out), "bytes": len(text_bytes), "sha256": fp, "sha256_full": full_sha,
        }, ensure_ascii=False))
    else:
        print(f"Captured -> {out}  (cred_id={a.id}, kind={a.kind}, username={username or '-'}, "
              f"sha256:{fp}, {len(text_bytes)} bytes)")
        print("The secret was typed in the dialog; no plaintext file was created. Keep the ciphertext where your workflow stores credentials.")
    return 0


# Code points that are visually empty or ignorable but are not in categories Cc/Cf/Zl/Zp:
# the Unicode Default_Ignorable_Code_Point ranges (Hangul fillers, variation selectors,
# Mongolian free variation selectors, tag characters, ...) plus BRAILLE PATTERN BLANK,
# which looks like an ordinary space. They are escaped like control characters so a
# "blank looking" argument cannot hide anything.
_INVISIBLE_RANGES = (
    (0x034F, 0x034F), (0x115F, 0x1160), (0x17B4, 0x17B5), (0x180B, 0x180F),
    (0x2060, 0x206F), (0x2800, 0x2800), (0x3164, 0x3164), (0xFE00, 0xFE0F),
    (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8), (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
)


def _needs_escape(ch: str) -> bool:
    cat = unicodedata.category(ch)
    if cat in ("Cc", "Cf", "Zl", "Zp"):
        return True
    # Non-ASCII space separators (no-break space U+00A0, U+2000-U+200A, U+3000, ...)
    # look like plain spaces in a dialog, so a different argument would look identical.
    # Only the ASCII space U+0020 stays as it is.
    if cat == "Zs" and ch != " ":
        return True
    cp = ord(ch)
    return any(lo <= cp <= hi for lo, hi in _INVISIBLE_RANGES)


def _quote_units(arg: str) -> list[str]:
    r"""Split an argument into display units for a quoted string.

    Each unit is one printable character, \" (quote), \\ (backslash), or one \uXXXX
    escape for invisible / formatting / non-ASCII space characters. Keeping escapes
    as whole units lets the preview truncate at a unit boundary, never inside an escape.
    """
    units = []
    for ch in str(arg or ""):
        if ch == '"':
            units.append('\\"')
        elif ch == "\\":
            units.append("\\\\")
        elif _needs_escape(ch):
            cp = ord(ch)
            units.append(f"\\u{cp:04x}" if cp <= 0xFFFF else f"\\U{cp:08x}")
        else:
            units.append(ch)
    return units


def _escape_arg(arg: str) -> str:
    r"""Escaped content of an argument (without the surrounding quotes).

    - \" for a literal double quote and \\ for a literal backslash, so quotes and
      backslashes can no longer blur the boundary between two arguments.
    - Invisible / formatting characters -- Unicode categories Cc, Cf, Zl, Zp,
      non-ASCII space separators (Zs: U+00A0, U+2000-U+200A, U+202F, U+205F,
      U+3000, ...), plus the Default_Ignorable ranges and BRAILLE PATTERN BLANK --
      are shown as \uXXXX (or \UXXXXXXXX above U+FFFF).
    - Everything else (the ASCII space U+0020, other printable characters, CJK,
      emoji bases, ...) is unchanged, no length cap.
    The mapping is injective: the original argument can be recovered from the display
    (\\ -> \, \" -> ", \uXXXX / \UXXXXXXXX -> that code point). Known limit: printable
    look-alikes (combining marks such as e + U+0301 vs precomposed é, or homoglyph
    letters) are NOT escaped, because escaping them would break normal text in many
    scripts; they can still render alike.
    """
    return "".join(_quote_units(arg))


def _quote_arg(arg: str) -> str:
    """One argument with explicit boundaries: always double-quoted."""
    return '"' + _escape_arg(arg) + '"'


def _quoted_preview(arg: str, per_arg: int = 32) -> tuple[str, bool]:
    """Quoted argument for the compact preview; long ones are cut at a whole unit
    (never inside an escape) with '…(+N chars)' inside the quotes counting hidden
    original characters. Returns (text, was_truncated)."""
    units = _quote_units(arg)
    raw = "".join(units)
    if not raw:
        return '""', False
    if len(raw) <= per_arg:
        return '"' + raw + '"', False
    shown, width = [], 0
    for u in units:
        if width + len(u) > per_arg:
            break
        shown.append(u)
        width += len(u)
    if not shown:                       # a single unit longer than the budget
        shown = units[:1]
    hidden = len(units) - len(shown)
    return '"' + "".join(shown) + _ui(f'…(+{hidden} chars)"',f'…（另 {hidden} 字符）"'), True


def _exec_view(cmd: list[str], per_arg: int = 32, max_total: int = 480) -> tuple[str, bool]:
    """Build the exec command preview and report whether anything was cut.

    Format: "<full program argv[0]>" (N args): "<arg1>" "<arg2>" ...
    The program is shown as given (full path when the caller passed one, never just its
    basename), every argument is double-quoted with escapes so boundaries are explicit
    (["a b","c"] and ["a","b c"] look different), and a short command's preview is the
    complete command. Returns (text, truncated); truncated is True whenever the program,
    any argument, or the total budget was cut -- the expand toggle is driven by this
    boolean, not by parsing the preview text.
    """
    prog, truncated = _quoted_preview(cmd[0], per_arg + 8)
    args = cmd[1:]
    if not args:
        return _ui(f"{prog} (0 args)",f"{prog}（0 个参数）"), truncated
    pieces = []
    for a in args:
        piece, cut = _quoted_preview(a, per_arg)
        truncated = truncated or cut
        pieces.append(piece)
    head = _ui(f"{prog} ({len(args)} arg{'s' if len(args) != 1 else ''}):",f"{prog}（{len(args)} 个参数）：")
    out = head
    used = len(head)
    for i, piece in enumerate(pieces):
        if used + 1 + len(piece) <= max_total:
            out += " " + piece
            used += 1 + len(piece)
            continue
        rest = pieces[i:]
        out += _ui(f" … (+{len(rest)} more arg{'s' if len(rest) != 1 else ''}, {sum(len(p) for p in rest)} chars not shown)",f" …（另 {len(rest)} 个参数，{sum(len(p) for p in rest)} 字符未展示）")
        truncated = True
        break
    return out, truncated


def _exec_target(cmd: list[str], per_arg: int = 32, max_total: int = 480) -> str:
    """What exec is about to run, shown on the dialog (the compact preview)."""
    return _exec_view(cmd, per_arg, max_total)[0]


def _exec_full(cmd: list[str]) -> str:
    r"""Full escaped command behind the preview, for the 'Show full command' view.

    The complete program argv[0] and every argument, each double-quoted with the same
    quoting as the preview (no length cap), one numbered argument per line, so nothing
    in the real command is hidden, split ambiguously or silently changed.
    """
    args = cmd[1:]
    lines = [_ui(f"Program: {_quote_arg(cmd[0])}",f"程序：{_quote_arg(cmd[0])}"),
             _ui(f"Arguments: {len(args)}" + ("" if args else " (none)"),f"参数：{len(args)}" + ("" if args else "（无）"))]
    for i, arg in enumerate(args, 1):
        lines.append(f"{i:>2}. {_quote_arg(arg)}")
    return "\n".join(lines)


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
    if a.user_env:
        # reject before any dialog: the second assignment would silently overwrite the secret
        same = senv.upper() == a.user_env.upper() if os.name == "nt" else senv == a.user_env
        if same:
            raise VaultKitError(f"--user-env and --secret-env must be different names (both are {senv!r}); "
                                "the username would overwrite the secret")
    timeout = _timeout(a)
    requester = _one_line(getattr(a, "requester", "") or "", 60)
    hint = _one_line(getattr(a, "hint", "") or "", 120)
    label = _one_line(getattr(a, "label", "") or "", 160)
    head = [_requester_label(requester)]
    target_text, cut = _exec_view(cmd)
    expand = _exec_full(cmd) if cut else ""
    username = None
    if a.from_file:
        env_obj = parse_envelope(_read_cipher_text(a.from_file))
        if _has_pass_channel(a):
            data = decrypt_envelope(env_obj, _read_password(a))
        else:
            data = ask_unlock_decrypt(env_obj, requester=requester, timeout=timeout,
                                      purpose=label, target=target_text, expand_text=expand)
            if data is None:
                _diag(EXIT_CANCELLED, "Cancelled. Nothing was saved and no command was started.")
                return EXIT_CANCELLED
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
        if _has_values_channel(a):
            vals = _read_values(a, (1 if need_user else 0) + 1)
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
                        _step(step,total), *head, notice, _ui(label,f"用途（申请方自行申报）：{label}"),
                        _ui(f"Will run: {target_text}",f"将执行：{target_text}"),
                        _ui(f"Enter the username for this one-time use. NOT saved; passed only as ${a.user_env}.",f"请输入本次使用的用户名；不保存，仅传给命令的 ${a.user_env}。"),
                    )
                    u = dialog_ask(_dlg_title("One-time input", step, total), prompt, hidden=False,
                                   timeout=timeout, expand_text=expand)
                    if u is None:
                        _diag(EXIT_CANCELLED, "Cancelled. Nothing was saved and no command was started.")
                        return EXIT_CANCELLED
                    if not u.strip():
                        notice = _ui("The username was empty — it is required for --user-env. Please enter it again.","用户名为空，本次操作需要用户名，请重新输入。")
                        continue
                    username = u.strip()
                    break
            step += 1
            notice = ""
            while True:
                prompt = _dlg_body(
                    _step(step,total), *head, notice, _ui(label,f"用途（申请方自行申报）：{label}"), _ui(hint,f"输入提示：{hint}") if hint else "",
                    _ui(f"Will run: {target_text}",f"将执行：{target_text}"),
                    _ui(f"Enter the one-time value. NOT saved; passed only to the launched command as ${senv}.",f"请输入一次性凭据值；不保存，仅传给即将启动的命令的 ${senv}。"),
                    _ui("Do not paste this into chat.","请勿将此值发送到聊天中。"),
                )
                secret = dialog_ask(_dlg_title("One-time input", step, total), prompt, hidden=True,
                                    timeout=timeout, expand_text=expand)
                if secret is None:
                    _diag(EXIT_CANCELLED, "Cancelled. Nothing was saved and no command was started.")
                    return EXIT_CANCELLED
                if secret == "":
                    notice = _ui("The value was empty — the command was not started. Please enter it again.","输入值为空，命令尚未启动，请重新输入。")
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

    # Catch the interrupts a caller / timeout wrapper is likely to send while the child
    # runs. SIGTERM and SIGHUP default to killing VaultKit silently (no 204, no message),
    # which callers would mistake for "nothing ran"; turn them into the same outcome
    # UNKNOWN path as Ctrl+C. Windows: SIGTERM and SIGBREAK (Ctrl+Break) where available.
    installed_signals = []

    def _make_handler(signame):
        def _handler(signum, frame):
            raise _ExecInterrupted(signame)
        return _handler

    candidates = ("SIGTERM", "SIGBREAK") if os.name == "nt" else ("SIGTERM", "SIGHUP")
    for signame in candidates:
        sig = getattr(signal, signame, None)
        if sig is None:
            continue
        try:
            old = signal.signal(sig, _make_handler(signame))
        except (ValueError, OSError):
            continue        # e.g. not the main thread / unsupported signal on this OS
        installed_signals.append((sig, old))

    proc = None
    try:
        try:
            proc = subprocess.Popen(cmd, env=child_env)
            raw_rc = proc.wait()
        except FileNotFoundError as exc:
            raise VaultKitError(f"command not found: {cmd[0]}") from exc
        except OSError as exc:
            if proc is None:
                raise VaultKitError(f"could not start command: {exc}") from exc
            raise
        except (KeyboardInterrupt, _ExecInterrupted) as exc:
            sig_name = getattr(exc, "signame", "SIGINT")
            if proc is None:
                # Interrupted while starting: we cannot prove the child never started.
                _diag(EXIT_OUTCOME_UNKNOWN,
                      f"the command was interrupted while being started ({sig_name}); its result is UNKNOWN"
                      " — verify whether it ran before retrying")
                return EXIT_OUTCOME_UNKNOWN
            # The child was already started. Do NOT report 201 "nothing ran": its effect is
            # unknown and it may still be running, so the caller must verify before retrying.
            _diag(EXIT_OUTCOME_UNKNOWN,
                  f"the command was started (pid {proc.pid}, interrupted by {sig_name}) and then interrupted; "
                  "its result is UNKNOWN (it may still be running) — verify its effect before retrying")
            return EXIT_OUTCOME_UNKNOWN
    finally:
        for sig, old in installed_signals:
            try:
                signal.signal(sig, old)
            except (ValueError, OSError):
                pass
    # The command ran: its own exit code is the result. A machine-readable line is always
    # printed so callers can tell "the command returned N" from a VaultKit failure.
    rc = raw_rc if raw_rc >= 0 else 128 - raw_rc
    _child_exit_line(rc)
    return rc


def cmd_info(a) -> int:
    env = parse_envelope(_read_cipher_text(a.cipher))
    print(json.dumps(envelope_info(env), ensure_ascii=False, indent=2))
    return 0


class _Parser(argparse.ArgumentParser):
    """ArgumentParser whose usage errors exit with VaultKit's own error code (203), not 2."""

    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(EXIT_ERROR, f"vaultkit-error: {EXIT_ERROR} — {message}\n")


def build_parser() -> argparse.ArgumentParser:
    ap = _Parser(prog="vaultkit", description="Encrypt credential records as portable text ciphertext (stateless)")
    ap.add_argument("--version", action="store_true", help="show version")
    ap.add_argument("--language", choices=("auto","zh-CN","en"), default="auto", help="dialog language")
    sub = ap.add_subparsers(dest="cmd")

    p = sub.add_parser("seal", help="encrypt a plaintext file into text ciphertext (password dialog twice)")
    p.add_argument("--language", choices=("auto","zh-CN","en"), default=argparse.SUPPRESS, help="dialog language")
    p.add_argument("plain", help="plaintext file path (JSON recommended)")
    p.add_argument("-o", "--out", required=True, help="output ciphertext file (must not exist)")
    p.add_argument("--id", required=True, help="credential id, e.g. CRED-EXAMPLE-01; bound during decryption")
    p.add_argument("--requester", default="", help="who is asking; shown in the dialog")
    p.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="seconds before a dialog gives up (0 = never)")
    p.add_argument("--pass-fd", type=int, default=None, help=argparse.SUPPRESS)
    p.add_argument("--pass-file", default=None, help=argparse.SUPPRESS)
    p.set_defaults(func=cmd_seal)

    p = sub.add_parser("unseal", help="decrypt and print the plaintext to stdout (one password dialog)")
    p.add_argument("--language", choices=("auto","zh-CN","en"), default=argparse.SUPPRESS, help="dialog language")
    p.add_argument("cipher", help="ciphertext file; '-' reads from stdin")
    p.add_argument("--requester", default="", help="who is asking; shown in the dialog")
    p.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="seconds before a dialog gives up (0 = never)")
    p.add_argument("--pass-fd", type=int, default=None, help=argparse.SUPPRESS)
    p.add_argument("--pass-file", default=None, help=argparse.SUPPRESS)
    p.set_defaults(func=cmd_unseal)

    p = sub.add_parser("reveal", aliases=["view"], help="human-only private local graphical view; never prints plaintext")
    p.add_argument("--language", choices=("auto","zh-CN","en"), default=argparse.SUPPRESS, help="dialog language")
    p.add_argument("cipher", help="existing local ciphertext file (not stdin)")
    p.add_argument("--requester", default="", help="who is asking; shown in the dialog")
    p.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="unlock dialog timeout 1..300 seconds")
    p.add_argument("--remask-seconds", type=int, default=120, help="auto-mask 15..300 seconds, 0 disables timed masking; never auto-closes")
    p.set_defaults(func=cmd_reveal)

    p = sub.add_parser("info", help="show ciphertext header only (no password)")
    p.add_argument("cipher", help="ciphertext file; '-' reads from stdin")
    p.set_defaults(func=cmd_info)

    p = sub.add_parser("capture", help="seal a credential typed by the human in the dialog (no plaintext file, never printed)")
    p.add_argument("--language", choices=("auto","zh-CN","en"), default=argparse.SUPPRESS, help="dialog language")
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
    p.add_argument("--pass-file", default=None, help=argparse.SUPPRESS)
    p.add_argument("--values-fd", type=int, default=None, help=argparse.SUPPRESS)
    p.add_argument("--values-file", default=None, help=argparse.SUPPRESS)
    p.set_defaults(func=cmd_capture)

    p = sub.add_parser("exec", help="run a command with a secret injected via env (one-time dialog input, or --from stored ciphertext)")
    p.add_argument("--language", choices=("auto","zh-CN","en"), default=argparse.SUPPRESS, help="dialog language")
    p.add_argument("--label", required=True, help="what the value is for; shown in the dialog and the audit line")
    p.add_argument("--from", dest="from_file", default=None, help="use a stored ciphertext record instead of asking for a value")
    p.add_argument("--ask-username", action="store_true", help="also ask the human for a username (with --user-env)")
    p.add_argument("--secret-env", default="VAULTKIT_SECRET", help="child env var that receives the secret (default VAULTKIT_SECRET)")
    p.add_argument("--user-env", default=None, help="child env var that receives the username (optional)")
    p.add_argument("--requester", default="", help="who is asking; shown in the dialog")
    p.add_argument("--hint", default="", help="short hint about the value format, shown in the dialog")
    p.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="seconds before a dialog gives up (0 = never)")
    p.add_argument("--pass-fd", type=int, default=None, help=argparse.SUPPRESS)
    p.add_argument("--pass-file", default=None, help=argparse.SUPPRESS)
    p.add_argument("--values-fd", type=int, default=None, help=argparse.SUPPRESS)
    p.add_argument("--values-file", default=None, help=argparse.SUPPRESS)
    p.add_argument("command", nargs=argparse.REMAINDER, help="command to run, after --")
    p.set_defaults(func=cmd_exec)

    p = sub.add_parser("runtime-check", help="check selected Python/Tcl/Tk/dependency versions without GUI")
    p.set_defaults(func=cmd_runtime_check)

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
    token = _UI_LANGUAGE.set(_choose_language(a.language))
    try:
        if a.func in (cmd_seal, cmd_unseal, cmd_reveal, cmd_capture, cmd_exec):
            _require_python_runtime()
        return int(a.func(a) or 0)
    except DialogTimeout as exc:
        _diag(EXIT_TIMEOUT, str(exc))
        return EXIT_TIMEOUT
    except BadPassword as exc:
        _diag(EXIT_BAD_PASSWORD, str(exc))
        return EXIT_BAD_PASSWORD
    except VaultKitError as exc:
        _diag(EXIT_ERROR, str(exc))
        return EXIT_ERROR
    except UnicodeDecodeError:
        _diag(EXIT_ERROR, "file is not valid UTF-8 text")
        return EXIT_ERROR
    except KeyboardInterrupt:
        _diag(EXIT_CANCELLED, "Cancelled before any command was started; nothing was run.")
        return EXIT_CANCELLED
    finally:
        _UI_LANGUAGE.reset(token)


if __name__ == "__main__":
    sys.exit(main())
