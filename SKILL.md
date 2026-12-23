---
name: vaultkit-credentials
description: 双库 VaultKit 密文凭据的读写规则。需要存新系统凭据，或在双库看到 CRED-ID 密文、接入卡要取值时使用。
---

# VaultKit 凭据技能

## 何时使用

- 在 Obsidian 或 Anytype 看到 `BEGIN VAULTKIT MESSAGE` 密文，或句柄表里指向 `.vk` / VaultKit 密文。
- 新建系统、拿到账号密码或 key，要把它以密文记进双库。

## 铁律

1. 密码永远由人在弹窗里输入。**绝不**让用户本人把密码发到聊天、写进文件、放进命令行参数或环境变量。
2. 不打印、不复述解密出来的 `secret`；只用于完成当前动作。不把它写进笔记、日志、git。
3. 密文两库各放一份同一段文本；句柄表只写 `CRED-ID` 和位置，不写值、不写用户名。
4. 弹窗取消或报错就停，不要重试骗密码，把结果告诉用户本人。退出码：`0` 成功；`2` 密码不对或密文被改（停下、告诉用户；用户说再试才重新发起，不许连环重试）；`130` 用户点了取消（停下）；`1` 其他错误。
5. 不要修改、覆盖或替换 vaultkit 工具本体；运行前核对双库记录的 SHA-256。
6. 没有图形界面（无头/云端）时不要调用 unseal；请用户本人在本机执行。
7. 写 Vault 被自己的沙箱挡住时（如 Codex workspace-write）：不要改权限，走落库标准 §10.2 的 Obsidian 本地 REST（`python3 "<VAULT>/90 系统/双库工具/obs_write.py" put <路径> <本地文件>`；key 在 `~/.shuangku/obsidian.key`）。
8. 所有 Agent 通用、不按 Agent 名单发权限：谁都能按本文件读、写、改；不需要给某个 Agent 单独授权或单独发 key。

## 读取凭据

1. 从双库取密文：Obsidian 读 `80 私密/凭据/加密/<CRED-ID>.vk`；Anytype 取页面的代码块文本。
2. 运行（用装好 cryptography 的 Python）：

   ```bash
   python3 <VAULT>/90 系统/双库工具/vaultkit/vaultkit.py unseal <文件或 ->
   ```

   不要把 Anytype 里的密文先存成明文文件；用管道：把密文通过 stdin 传给 `unseal -`。
3. 解析 stdout 的 JSON，取 `secret` / `username` 等字段用于本次操作。
4. 用完不在回复里回显值；总结只说“已用 CRED-xxx 完成什么”。

## 写入新凭据

1. 准备明文 JSON（cred_id / system / kind / username / secret / url / scope / updated），写入临时明文文件（0600，放在 `80 私密` 外的私有临时位置）。
2. 选 CRED-ID（`CRED-<系统大写>-NN`，不重复），运行：

   ```bash
   python3 <VAULT>/90 系统/双库工具/vaultkit/vaultkit.py seal <临时JSON> -o <目标.vk> --id <CRED-ID>
   ```

   弹窗由用户本人输入两次密码。
3. 成功后立即删除临时明文文件；把密文文本分别写入 Obsidian 与 Anytype；句柄表加一行、系统页补接入卡。
4. 告知用户本人结果：`CRED-ID`、两处位置；不重复值。


## 修改 / 轮换凭据

改值（换密码、换 key、改账号）：

1. `unseal` 旧密文（用户输密码）→ 得到 JSON；只改要改的字段，其余原样保留，更新 `updated`。
2. 新 JSON 写到私有临时文件（0600，别放 Vault 里），`seal` 成新密文（`--id` 同旧）；弹窗输密码（用总口令）。**立刻删临时文件。**
3. 两处密文一起换：Obsidian `80 私密/凭据/加密/<CRED-ID>.vk` 覆盖；Anytype 页面代码块换成同一段新密文。两处 `sha256` 比对一致；旧密文不留。
4. 句柄表更新 `末次验证`，系统页接入卡补验证结论；总结只报 CRED-ID、位置、改了哪些字段名，不回显值。
5. 完成后 `info` 看新密文头部正常；条件允许再 `unseal` 一次确认能解。

换总口令（全部密文一起，改的是口令不是值）：

- 逐条：`unseal`（旧口令）→ `seal`（新口令，同一 `--id`）→ Obsidian 与 Anytype 两处替换。
- 全换完再宣布「口令已换」；没换完前旧口令还能解旧密文，别丢旧口令。

## 找不到工具时

工具与说明见双库《凭据与接入标准》第 10 节；仓库随附 `wheels/` 可离线安装。
