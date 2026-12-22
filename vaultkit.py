#!/usr/bin/env python3
"""vaultkit — 双库通用的凭据密文小工具（一次性、无状态）

用途：
  把一段凭据明文（建议 JSON）加密成一段文本密文，可原样贴进 Obsidian / Anytype；
  需要时由人当场输入密码解密。工具不保存密码，不驻留，不留缓存。

用法：
  python3 vaultkit.py seal   <明文文件> -o <密文文件> --id <CRED-ID>
  python3 vaultkit.py unseal <密文文件|-> [--pass-fd N]
  python3 vaultkit.py info   <密文文件|->
  python3 vaultkit.py version

约定：
  - 密文是 ASCII 文本（BEGIN/END 包起来的 Base64 JSON），两边笔记软件都能存。
  - 密码只从弹窗（macOS 原生对话框；其它系统 Tk）或测试用的 --pass-fd 读，不接受 --password 参数、不写文件、不进日志。
  - KDF: scrypt(N=32768,r=8,p=1) → AES-256-GCM；AAD 绑定 cred_id（改编号会解不开）。
  - unseal 只把明文写到 stdout；不改源文件、不生成临时文件。
  - --pass-fd 仅用于自动化测试/集成（由调用方提供文件描述符）；日常请让弹窗输密码。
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

VERSION = "1.0.0"
ARMOR_BEGIN = "-----BEGIN VAULTKIT MESSAGE-----"
ARMOR_END = "-----END VAULTKIT MESSAGE-----"
MAX_INPUT = 2 * 1024 * 1024  # 2 MiB
SCRYPT_N, SCRYPT_R, SCRYPT_P, DK_LEN = 32768, 8, 1, 32
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")


class VaultKitError(Exception):
    """可直接展示给用户的错误。"""


class BadPassword(VaultKitError):
    """密码不对，或密文被改动。"""


class BadCiphertext(VaultKitError):
    """密文格式不对。"""


def _aesgcm():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except Exception as exc:  # pragma: no cover
        raise VaultKitError(
            "缺少依赖 cryptography。请先安装：\n"
            "  python3 -m pip install --no-index --find-links wheels cryptography\n"
            "或联网：python3 -m pip install 'cryptography>=44'\n"
            f"（{type(exc).__name__}: {exc}）"
        ) from exc
    return AESGCM


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _b64d(s: str, what: str = "字段") -> bytes:
    try:
        return base64.b64decode(s.encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError) as exc:
        raise BadCiphertext(f"{what} 不是合法 Base64") from exc


def _now_iso() -> str:
    return _dt.datetime.now(_dt.timezone(_dt.timedelta(hours=8))).isoformat(timespec="seconds")


def _derive(password: str, salt: bytes, n: int = SCRYPT_N, r: int = SCRYPT_R, p: int = SCRYPT_P) -> bytes:
    if not password:
        raise VaultKitError("密码不能为空")
    if not (2 ** 14 <= n <= 2 ** 20 and 1 <= r <= 32 and 1 <= p <= 16):
        raise BadCiphertext("KDF 参数超出允许范围")
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p,
                          maxmem=256 * 1024 * 1024, dklen=DK_LEN)


# ── 信封格式 ────────────────────────────────────────────────────────────

def encrypt_bytes(cred_id: str, password: str, data: bytes, created: str | None = None) -> str:
    """加密并返回带 BEGIN/END 的文本密文。"""
    if not isinstance(cred_id, str) or not ID_RE.match(cred_id):
        raise VaultKitError("--id 只能由字母、数字、点、下划线、连字符组成（1–80 位），推荐 CRED-XXX-01")
    if not data:
        raise VaultKitError("明文为空")
    if len(data) > MAX_INPUT:
        raise VaultKitError(f"明文太大（上限 {MAX_INPUT // 1024} KiB）")
    AESGCM = _aesgcm()
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = _derive(password, salt)
    aad = f"vaultkit:v1:{cred_id}".encode("utf-8")
    ct = AESGCM(key).encrypt(nonce, data, aad)  # 含 16 字节 tag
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
    """从文本密文（装甲/裸 Base64/JSON）解析信封，只做结构校验，不验密码。"""
    if not isinstance(text, str) or not text.strip():
        raise BadCiphertext("密文为空")
    t = text.strip()
    payload: bytes
    if ARMOR_BEGIN in t:
        lines = t.splitlines()
        try:
            i = lines.index(ARMOR_BEGIN)
            j = lines.index(ARMOR_END, i + 1)
        except ValueError as exc:
            raise BadCiphertext("BEGIN/END 标记不完整") from exc
        body = "".join(x.strip() for x in lines[i + 1:j])
        payload = _b64d(body, "装甲内容")
    elif t.startswith("{"):
        payload = t.encode("utf-8")
    else:
        payload = _b64d("".join(t.split()), "密文")
    try:
        env = json.loads(payload.decode("utf-8"))
    except Exception as exc:
        raise BadCiphertext("密文内容不是合法 JSON") from exc
    if not isinstance(env, dict) or env.get("v") != 1:
        raise BadCiphertext("不认识的密文版本")
    if env.get("aead") != "AES-256-GCM":
        raise BadCiphertext("不支持的算法")
    if not isinstance(env.get("cred_id"), str) or not ID_RE.match(env["cred_id"]):
        raise BadCiphertext("cred_id 不合法")
    kdf = env.get("kdf")
    if not isinstance(kdf, dict) or kdf.get("name") != "scrypt":
        raise BadCiphertext("KDF 字段异常")
    for k in ("n", "r", "p"):
        if not isinstance(kdf.get(k), int):
            raise BadCiphertext("KDF 字段异常")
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
        raise BadPassword("密码不对，或密文被改动") from exc


def envelope_info(env: dict) -> dict:
    return {
        "v": env["v"],
        "cred_id": env["cred_id"],
        "created": env.get("created", ""),
        "kdf": {"name": "scrypt", "n": env["kdf"]["n"], "r": env["kdf"]["r"], "p": env["kdf"]["p"]},
        "aead": env["aead"],
        "ciphertext_bytes": len(env["ct"]),
    }


# ── 密码输入（弹窗；绝不走命令行参数）──────────────────────────────────

_OSA_ASK = """
on run argv
  set t to item 1 of argv
  set p to item 2 of argv
  try
    set r to display dialog p with title t default answer "" with hidden answer buttons {"取消", "确定"} default button "确定" with icon caution
    return text returned of r
  on error number -128
    return "__VAULTKIT_CANCEL__"
  end try
end run
"""


def _osascript_ask(title: str, prompt: str):
    """macOS 原生弹窗（不依赖 Tk/Tcl）；取消返回 None。"""
    try:
        cp = subprocess.run(["osascript", "-e", _OSA_ASK, title, prompt],
                            capture_output=True, text=True)
    except FileNotFoundError as exc:
        raise VaultKitError("系统没有 osascript，无法弹出密码框") from exc
    if cp.returncode != 0:
        raise VaultKitError("系统对话框失败：" + (cp.stderr.strip()[:200] or "未知错误"))
    out = cp.stdout[:-1] if cp.stdout.endswith("\n") else cp.stdout
    if out == "__VAULTKIT_CANCEL__":
        return None
    return out


def _tk_ask(title: str, prompt: str):
    """macOS 用系统原生对话框；其他系统用 Tk 遮罩输入框。取消返回 None。"""
    if sys.platform == "darwin":
        return _osascript_ask(title, prompt)
    try:
        import tkinter as tk
        from tkinter import simpledialog
    except Exception as exc:
        raise VaultKitError(f"没有可用的图形界面（tkinter）：{exc}") from exc
    root = tk.Tk()
    try:
        root.withdraw()
        root.focus_force()
        try:
            root.attributes("-topmost", True)
        except Exception:
            pass
        root.update()
        return simpledialog.askstring(title, prompt, show="*", parent=root)
    finally:
        try:
            root.destroy()
        except Exception:
            pass


def gui_new_password(cred_id: str) -> str | None:
    title = "VaultKit · 加密"
    pw = _tk_ask(title, f"为 {cred_id} 设置新密码（至少 8 位）：")
    if pw is None:
        return None
    if len(pw) < 8:
        raise VaultKitError("密码至少 8 位")
    pw2 = _tk_ask(title, "再输入一次确认：")
    if pw2 is None:
        return None
    if pw != pw2:
        raise VaultKitError("两次输入不一致")
    return pw


def gui_unlock_password(cred_id: str) -> str | None:
    return _tk_ask("VaultKit · 解锁", f"输入密码解锁 {cred_id}：")


def _read_pfd(fd: int) -> str:
    try:
        with os.fdopen(fd, "r", encoding="utf-8", closefd=True) as f:
            line = f.readline()
    except OSError as exc:
        raise VaultKitError(f"读取 --pass-fd 失败：{exc}") from exc
    if not line:
        raise VaultKitError("--pass-fd 没读到密码行")
    return line.rstrip("\r\n")


# ── 文件 IO ─────────────────────────────────────────────────────────────

def _read_cipher_text(path: str) -> str:
    if path == "-":
        raw = sys.stdin.buffer.read(MAX_INPUT + 65536)
    else:
        p = Path(path)
        if not p.is_file():
            raise VaultKitError(f"找不到密文文件：{p}")
        if p.stat().st_size > MAX_INPUT:
            raise VaultKitError("密文文件过大")
        raw = p.read_bytes()
    return raw.decode("utf-8", errors="strict")


# ── 命令 ────────────────────────────────────────────────────────────────

def cmd_seal(a) -> int:
    src = Path(a.plain)
    if not src.is_file():
        raise VaultKitError(f"找不到明文文件：{src}")
    data = src.read_bytes()
    if a.pass_fd is not None:
        pw = _read_pfd(a.pass_fd)
    else:
        pw = gui_new_password(a.id)
        if pw is None:
            print("已取消。", file=sys.stderr)
            return 130
    text = encrypt_bytes(a.id, pw, data)
    out = Path(a.out)
    if out.exists():
        raise VaultKitError(f"目标已存在，不覆盖：{out}（先改名或移走）")
    out.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(out, "x", encoding="utf-8") as f:
            f.write(text)
    except FileExistsError as exc:
        raise VaultKitError(f"目标已存在，不覆盖：{out}") from exc
    try:
        os.chmod(out, 0o600)
    except OSError:
        pass
    print(f"已加密 → {out}  (cred_id={a.id}, {len(text.encode('utf-8'))} 字节)")
    print(f"提醒：明文 {src} 仍在原处，记得自己处置；密文可贴进 Obsidian / Anytype。")
    return 0


def cmd_unseal(a) -> int:
    env = parse_envelope(_read_cipher_text(a.cipher))
    if a.pass_fd is not None:
        pw = _read_pfd(a.pass_fd)
    else:
        pw = gui_unlock_password(env["cred_id"])
        if pw is None:
            print("已取消。", file=sys.stderr)
            return 130
    data = decrypt_envelope(env, pw)
    out = getattr(sys.stdout, "buffer", None)
    if out is None:
        sys.stdout.write(data.decode("utf-8", errors="replace"))
    else:
        out.write(data)
        out.flush()
    return 0


def cmd_info(a) -> int:
    env = parse_envelope(_read_cipher_text(a.cipher))
    print(json.dumps(envelope_info(env), ensure_ascii=False, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="vaultkit", description="双库通用的凭据密文小工具（一次性、无状态）")
    ap.add_argument("--version", action="store_true", help="显示版本")
    sub = ap.add_subparsers(dest="cmd")

    p = sub.add_parser("seal", help="加密一份明文为文本密文（弹窗设密码两次）")
    p.add_argument("plain", help="明文文件路径（建议 JSON）")
    p.add_argument("-o", "--out", required=True, help="密文输出文件（不覆盖已存在文件）")
    p.add_argument("--id", required=True, help="凭据编号，如 CRED-KINGDEE-01；解密时绑定校验")
    p.add_argument("--pass-fd", type=int, default=None, help=argparse.SUPPRESS)
    p.set_defaults(func=cmd_seal)

    p = sub.add_parser("unseal", help="解密并输出明文到 stdout（弹窗输一次密码）")
    p.add_argument("cipher", help="密文文件；- 表示从 stdin 读")
    p.add_argument("--pass-fd", type=int, default=None, help=argparse.SUPPRESS)
    p.set_defaults(func=cmd_unseal)

    p = sub.add_parser("info", help="只看密文头部信息（不输密码）")
    p.add_argument("cipher", help="密文文件；- 表示从 stdin 读")
    p.set_defaults(func=cmd_info)

    p = sub.add_parser("version", help="显示版本")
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
    except BadPassword as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 2
    except VaultKitError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 1
    except UnicodeDecodeError:
        print("错误：文件不是合法的 UTF-8 文本", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("已取消。", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
