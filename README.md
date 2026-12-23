# VaultKit

仓库：GitHub 搜索 `agent-vaultkit`（MIT，公开）

双库（Obsidian / Anytype）通用的凭据密文小工具。一次性、无状态：没人输密码就不解密。

## 做什么

- 把凭据明文加密成一段 ASCII 文本，贴进 Obsidian 笔记或 Anytype 页面都能存。
- 用时运行一条命令，弹窗让本人输密码，明文写到标准输出。
- 不保存密码、不驻留、不装 Obsidian/Anytype 插件。

## 安装

要求 Python 3.10+ 和开源库 `cryptography`。macOS 的密码框用系统自带 osascript，不需要 tkinter；Windows 用 tkinter（python.org 安装包自带）。

```bash
# 离线：用仓库自带轮子（macOS arm64、Windows amd64）
python3 -m pip install --no-index --find-links wheels cryptography

# 联网
python3 -m pip install "cryptography>=44"
```

Windows 上用带 tkinter 的 Python（如 python.org 安装的 `py -3` / `C://Python314//python.exe`；WorkBuddy 内置 Python 可能没有 tkinter）。macOS 与 Windows（Python 3.14.7 / Tk 9.0）均已在真机实测弹窗与解密。

## 用法

```bash
# 加密：弹窗设密码两次，生成密文文件（权限 600，不覆盖已有文件）
python3 vaultkit.py seal cred.json -o CRED-KINGDEE-01.vk --id CRED-KINGDEE-01

# 解密：弹窗输一次密码，明文写到 stdout
python3 vaultkit.py unseal CRED-KINGDEE-01.vk

# 从 stdin 读密文（例如从 Anytype 页面复制的代码块）
python3 vaultkit.py unseal -

# 只看头部（不输密码、不解密）
python3 vaultkit.py info CRED-KINGDEE-01.vk

python3 vaultkit.py version
```

退出码：0 成功；1 用法或格式错误；2 密码不对或密文被改动；130 取消。
`seal` 不删明文源文件；`unseal` 不写文件、不改密文。

## 双库怎么放

- Obsidian：`80 私密/凭据/加密/<CRED-ID>.vk`，或笔记里的代码块。
- Anytype：一页一个凭据，密文放代码块里。
- 两库保存同一段密文；轮换时一起换。
- 句柄表的「值在哪」写两处位置，并注明 VaultKit 密文。

## 密文里的建议 JSON

```json
{
  "cred_id": "CRED-KINGDEE-01",
  "system": "金蝶云星空",
  "kind": "password",
  "username": "…",
  "secret": "…",
  "url": "https://…",
  "scope": "用途",
  "updated": "2026-12-23T03:00:00+08:00"
}
```

## 密文形态

```
-----BEGIN VAULTKIT MESSAGE-----
<Base64，每行 64 字符>
-----END VAULTKIT MESSAGE-----
```

整段放进 Markdown 代码块、普通笔记、Anytype 代码块都能被 `unseal` 识别。

## 设计

- scrypt（N=32768, r=8, p=1）派生 256 位密钥；每条密文随机 16 字节盐。
- AES-256-GCM；AAD 为 `vaultkit:v1:<cred_id>`，改编号就解不开。
- 密码只从系统弹窗（macOS osascript；其它系统 Tk）或测试用 `--pass-fd` 读；不接受 `--password` 参数，不写盘、不进日志。
- 无配置、无缓存、无临时文件；上限 2 MiB。

## 安全边界

1. 前提是 Agent 诚实、工具是原版。存心的 Agent 可以伪造弹窗或先改脚本再运行，把密码收走。缓解：只用仓库或双库记了 SHA-256 的原版；运行前核对哈希；核对弹窗里的 `cred_id`。
2. Touch ID / Windows Hello 属 v2，每台设备单独配对。
3. 弹窗要求有图形登录会话；无头机器或云端 Agent 弹不出窗口，需要在本机执行 `unseal`。
4. 忘记密码无法找回，请自行存进密码管理器。
5. `--pass-fd` 仅用于自测与集成，日常别用。

## 自测

```bash
python3 selftest.py
```

## 版本

- v1.0.0：口令弹窗加密文信封，双库通用。
- 后续：`unseal --exec` 直接注入命令；Touch ID / Windows Hello 绑定。
- 许可：MIT。
