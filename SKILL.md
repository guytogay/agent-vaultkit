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
4. 弹窗取消或报错就停，不要重试骗密码，把结果告诉用户本人。
5. 不要修改、覆盖或替换 vaultkit 工具本体；运行前核对双库记录的 SHA-256。
6. 没有图形界面（无头/云端）时不要调用 unseal；请用户本人在本机执行。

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

## 找不到工具时

工具与说明见双库《凭据与接入标准》第 10 节；仓库随附 `wheels/` 可离线安装。
