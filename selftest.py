#!/usr/bin/env python3
"""vaultkit 自测：python3 selftest.py（需要 cryptography）"""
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
PW = "correct horse battery staple 电子"
PLAIN = json.dumps({
    "cred_id": CFID,
    "system": "VaultKit 测试系统",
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
        raise AssertionError(f"{name}: 抛出 {type(exc).__name__} 而不是 {exc_type.__name__}: {exc}") from exc
    raise AssertionError(f"{name}: 没有报错")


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
            # Windows 不支持 subprocess 的 pass_fds；测试通道改走 stdin（fd 0）
            if stdin_bytes is not None:
                raise RuntimeError("Windows 上不能用 stdin 同时传密文和密码")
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
    print("== 模块收发测试 ==")
    armor = vk.encrypt_bytes(CFID, PW, PLAIN)
    assert armor.startswith(vk.ARMOR_BEGIN)
    assert "VK-TEST-SECRET-2026-OK" not in armor
    env = vk.parse_envelope(armor)
    info = vk.envelope_info(env)
    assert info["cred_id"] == CFID and info["aead"] == "AES-256-GCM"
    assert vk.decrypt_envelope(env, PW) == PLAIN
    ok("加密 → 解析 → 正确密码解回原文")
    ok("密文文本里不含明文 secret")

    expect_error("错密码被拒绝", vk.BadPassword, lambda: vk.decrypt_envelope(env, "wrong-password"))

    tampered = json.loads(json.dumps(env))
    ct = tampered["ct"]
    tampered["ct"] = ct[:10] + ("A" if ct[10] != "A" else "B") + ct[11:]
    expect_error("篡改密文被拒绝", vk.BadPassword, lambda: vk.decrypt_envelope(tampered, PW))
    ok("密文被改 → 解密失败")

    moved = json.loads(json.dumps(env))
    moved["cred_id"] = "CRED-VKTEST-02"
    expect_error("改 cred_id 被拒绝", vk.BadPassword, lambda: vk.decrypt_envelope(moved, PW))
    ok("改 cred_id → 解不开（AAD 绑定生效）")

    expect_error("非法 cred_id 被拒绝", vk.VaultKitError, lambda: vk.encrypt_bytes("bad/id", PW, PLAIN))

    print("== 双库承载形态测试 ==")
    wrapped = "说明文字\n\n```\n" + vk.encrypt_bytes(CFID, PW, PLAIN) + "```\n结尾\n"
    assert vk.decrypt_envelope(vk.parse_envelope(wrapped), PW) == PLAIN
    ok("整段密文夹在 Markdown 代码块里也能解析")

    naked = json.dumps(env, ensure_ascii=False)
    assert vk.decrypt_envelope(vk.parse_envelope(naked), PW) == PLAIN
    ok("裸 JSON 信封也能解析")

    print("== 命令行端到端（--pass-fd 测试通道）==")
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
        ok("CLI seal：生成密文")

        cp2 = run_cli(["seal", str(src), "-o", str(out), "--id", CFID], pass_pw=PW)
        assert cp2.returncode != 0 and "不覆盖" in cp2.stderr.decode("utf-8", "replace")
        ok("CLI seal：不覆盖已存在密文")

        cp = run_cli(["unseal", str(out)], pass_pw=PW)
        assert cp.returncode == 0 and cp.stdout == PLAIN, cp.stderr.decode("utf-8", "replace")
        ok("CLI unseal：正确密码，stdout 字节级等于原文")

        cp = run_cli(["unseal", str(out)], pass_pw="wrong password")
        assert cp.returncode == 2 and cp.stdout == b""
        ok("CLI unseal：错密码退出码 2，无输出")

        cp = run_cli(["info", str(out)])
        inf = json.loads(cp.stdout.decode("utf-8"))
        assert cp.returncode == 0 and inf["cred_id"] == CFID and "ct" not in inf
        ok("CLI info：只出头部，不含密文/明文")

        if os.name != "nt":
            cp = run_cli(["unseal", "-"], pass_pw=PW, stdin_bytes=out.read_bytes())
            assert cp.returncode == 0 and cp.stdout == PLAIN
            ok("CLI unseal -：从 stdin 读密文也能解")

        assert src.read_bytes() == PLAIN
        assert sorted(p.name for p in td.iterdir()) == ["plain.json", "sealed.vk"]
        ok("不动明文源文件、不留临时文件")

    print(f"\n全部通过：{len(PASSED)} 项")
    return 0


if __name__ == "__main__":
    sys.exit(main())
