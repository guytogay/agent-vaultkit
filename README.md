# VaultKit

VaultKit turns a credential record into a short block of ASCII text that you can keep wherever text lives — a note, a wiki page, a ticket, a config repo — and turns it back into plaintext on demand, behind a password dialog.

It is a single stateless CLI: it never stores your password, keeps no cache, and runs no background service.

## Quick start

Requires Python 3.10+ and the `cryptography` package (see [Install](#install)). In every example `<P>` means the exact validated Python interpreter path, not a literal shell argument; select it with the no-GUI `runtime-check` described below.

```console
$ cat cred.json
{
  "cred_id": "CRED-EXAMPLE-01",
  "system": "example-service",
  "kind": "password",
  "username": "alice",
  "secret": "correct horse battery staple",
  "url": "https://example.com",
  "scope": "read-only API access",
  "updated": "2026-01-01T00:00:00+00:00"
}

# Encrypt: prompts for a password twice, writes the ciphertext file (never overwrites)
$ <P> vaultkit.py seal cred.json -o CRED-EXAMPLE-01.vk --id CRED-EXAMPLE-01

# Decrypt: prompts once, prints the JSON record to stdout
$ <P> vaultkit.py unseal CRED-EXAMPLE-01.vk

# Inspect the header without decrypting (no password needed)
$ <P> vaultkit.py info CRED-EXAMPLE-01.vk
```

### Let the human type the secret instead of pasting it into chat

Two commands keep secret values out of chat transcripts, logs and argv:

```console
# Reusable credential (password, API key, token): the human types it in dialogs,
# VaultKit seals it straight to a ciphertext file (no plaintext file, never printed)
$ <P> vaultkit.py capture --id CRED-EXAMPLE-02 -o CRED-EXAMPLE-02.vk \
      --system example-service --kind api_key --ask-username

# One-time value (OTP, SMS/e-mail code, magic link): typed in a dialog,
# passed to the child process only through an environment variable, never stored
$ <P> vaultkit.py exec --label "SSH OTP for server X" -- sh -c '... "$VAULTKIT_SECRET" ...'

# Use a stored credential without reading the plaintext yourself
$ <P> vaultkit.py exec --label "call example API" --from CRED-EXAMPLE-02.vk \
      --secret-env API_TOKEN --user-env API_USER -- ./call-example.sh
```

**Reusable vs one-time:** store passwords, API keys, tokens, SSH passphrases and
login pairs (`capture`). Never store OTPs, verification codes, magic links, reset
tokens or anything single-use (`exec` without `--from`; nothing is written). The
child command must not print the injected variable; see the security model below.

`seal` does not delete the plaintext source file; delete it yourself once you have verified the ciphertext.

## What it is — and is not

- **Is:** a tiny ciphertext format (plain ASCII text) plus a CLI to encrypt and decrypt one credential record at a time.
- **Is not:** a password manager. There is no browser integration, no sync, no team sharing, no password recovery, and no background process.
- The ciphertext is a single text block, so it can be stored in any system that preserves text (version control, wikis, issue trackers, note apps). Keep backups of the ciphertext; losing it loses the credential.

## Install

Python 3.10+ and `cryptography>=44` are required. Since v1.6.1 unsupported approval runtimes fail before any GUI. The full graphical approval UI additionally requires Tcl/Tk 8.6+ (a previously validated Tk 9 runtime is preferred). Select a specific interpreter, not PATH `python3`, and run `"<validated-python>" vaultkit.py runtime-check` after verifying SHA256SUMS. Exit 0 / `full_gui_eligible:true` means version eligibility only (no window is opened); it does not establish graphical login, screen layout or glyph rendering. Use the same interpreter for the actual operation. A device administrator may promote a stable local runtime alias only after actual GUI validation, e.g. `$HOME/.shuangku/vaultkit-runtime/current/venv/bin/python` (Mac), or `$HOME/.shuangku/vaultkit-runtime/current/venv/Scripts/python.exe` (Windows); if the alias does not exist, use the exact previously validated interpreter, never a guessed system Python. On macOS `/usr/bin/python3` may be Python 3.9 with Tk 8.5, which is refused before a misleading blank window appears. An unavailable Tk still has the existing short-command Mac fallback; an obsolete Tk is explicitly refused, never silently downgraded. If a deliberate AppleScript fallback is necessary, its existing preview/reveal restrictions still apply.

```bash
# Offline (wheels for macOS arm64 and Windows amd64 are in this repository)
"<P>" -m pip install --no-index --find-links wheels cryptography

# Or from PyPI
"<P>" -m pip install "cryptography>=44"
```

The dialog is drawn with tkinter on every platform (the python.org installer for Windows includes it, e.g. `C:\Python311\python.exe` or the `py` launcher; on macOS a Tk window is used when tkinter can start, otherwise the built-in `osascript` dialog is used as a fallback and needs no tkinter). Linux uses tkinter.

Windows notes: ciphertext files are written as LF-only bytes, byte-identical to macOS/Linux; `os.chmod(0o600)` has no effect on Windows (permissions come from your user profile's ACL).

## Usage

```text
<P> vaultkit.py seal   <plaintext-file> -o <ciphertext-file> --id <CRED-ID>
<P> vaultkit.py unseal <ciphertext-file | ->
<P> vaultkit.py info   <ciphertext-file | ->
<P> vaultkit.py capture --id <CRED-ID> -o <ciphertext-file> [--system S] [--kind K] [--ask-username] [--username U] [--url U] [--scope S] [--note N]
                            [--requester NAME] [--hint TEXT] [--timeout SEC] [--json]
<P> vaultkit.py exec   --label "<what for>" [--from <ciphertext-file>] [--ask-username] [--secret-env NAME] [--user-env NAME]
                            [--requester NAME] [--hint TEXT] [--timeout SEC] -- <command...>
<P> vaultkit.py version
```

- `seal` prompts for a password twice, derives a key with scrypt, and writes an ASCII ciphertext file (mode 600). It refuses to overwrite an existing file.
- `unseal` prompts for the password, decrypts, and writes the plaintext record to stdout. Use `-` to read the ciphertext from stdin.
- `info` prints the non-secret envelope header (credential id, KDF parameters, created time).
- `capture` collects a reusable credential through a small dialog wizard: step-numbered prompts ask for the values first (username if `--ask-username`, then the masked secret), then the master password twice, then show a summary page (cred_id, system, username, secret length only, ciphertext fingerprint) with Save / Cancel before anything is written. Invalid input (empty secret, password under 8 characters, passwords differ) re-opens the dialog with the reason instead of ending the command. `--requester` shows who is asking and `--hint` shows the expected format in the dialogs. Stdout prints the id, kind, username, a short fingerprint and the path -- never the value; `--json` prints the same as one JSON object.
  Masked fields (secret, master password) have a small **eye icon inside the right edge of the input field**: click it to reveal the typed text (it turns into an eye with a slash; click again to hide). Non-secret fields such as the username are shown in plain text. In masked fields the clipboard is one-way: Paste and Select All work, while Cut and Copy are removed from the right-click menu and their shortcuts are blocked, so a secret or master password is not left behind in the clipboard history. The dialog is drawn with Tk (also on macOS); if tkinter is not usable on macOS, the built-in AppleScript dialog is used instead (text Show/Hide buttons; its clipboard follows the system dialog).
- `exec` runs a command with the secret in its environment (`VAULTKIT_SECRET`, or `--secret-env`). Without `--from` the human types a one-time value in a dialog and nothing is saved; with `--from` a stored record is decrypted in memory and injected (plus `username` into `--user-env`); a wrong password re-opens the dialog with an attempt notice (3 attempts). **Every exec mode shows the command before asking for the secret** (the one-time dialogs and the `--from` unlock dialog use the same preview): the full program `argv[0]` (never just its basename), the argument count `(N args)` and every argument double-quoted with explicit boundaries, e.g. `Will run: "/usr/bin/tool" (2 args): "a b" "c"` -- `["a b","c"]` and `["a","b c"]`, or `/usr/bin/tool` and `/tmp/tool`, display differently. Inside quotes `\` becomes `\\`, `"` becomes `\"`, and invisible / formatting characters (Unicode Cc/Cf/Zl/Zp; non-ASCII space separators such as U+00A0, U+2000-U+200A, U+202F, U+205F, U+3000; Default_Ignorable ranges such as variation selectors U+FE0F, Hangul fillers, tag characters; BRAILLE PATTERN BLANK U+2800) are written as visible escapes such as `\u202e`, `\u00a0` or `\u0009`, so the display is unambiguous and reversible; ASCII spaces, CJK and emoji bases stay as they are (known limit below). A short command's preview is the complete command. Each argument is cut at 32 characters (program at 40) with an explicit `…(+N chars)` marker counting hidden original characters and never splitting an escape; only if the preview exceeds 480 characters are the remaining arguments replaced by one explicit `… (+K more args, +M chars not shown)` marker. When anything was cut, the Tk dialog shows a `Show full command (N chars)` toggle opening a read-only scrollable view with the complete quoted program and every argument numbered, no length cap; the window stays within the screen so the password field and Cancel/OK remain visible. If anything was cut and the dialog backend cannot show the full command (the AppleScript fallback has no expand view), VaultKit refuses to authorize (exit 203, no dialog, nothing runs) instead of asking for approval of an incomplete command. Caller-supplied dialog text (`--requester`, `--label`, `--hint`, capture `--system`) is forced onto one line: every control and format character (Unicode categories Cc, Cf, Zl, Zp) becomes a space, whitespace is collapsed and length is capped, so it cannot forge extra dialog lines, flip text direction or hide characters. `--user-env` and `--secret-env` must be different names: a clash is rejected before any dialog opens (the username would otherwise overwrite the secret). Values are never placed in argv or printed by VaultKit.
- `--timeout SEC` (default 300, 0 disables) closes any dialog that is not answered in time; the command then exits with code `202` and nothing is saved (no command is started).
- The `--id` given to `seal` is bound to the ciphertext as authenticated data: decrypting with a different id or a modified envelope fails.

Exit codes: VaultKit's own outcomes use the `200`–`204` block: `200` wrong password or modified ciphertext (after 3 attempts), `201` cancelled before any command was started / Save not clicked, `202` a dialog timed out, `203` VaultKit error (usage, unreadable file, target exists, command not found, refusal to authorize because the full command cannot be shown; argument-parser errors also exit `203`), `204` (exec only) the command was started and then interrupted — its result is UNKNOWN and it may still be running, so verify before retrying. VaultKit catches Ctrl+C (`SIGINT`), timeout-style `SIGTERM` and `SIGHUP` on POSIX (and `SIGINT` / `SIGBREAK` where available on Windows) while the child runs, and reports the child pid and signal in the message; uncatchable kills (`SIGKILL`, forced `TerminateProcess`, power loss, a console close the OS does not deliver as a catchable signal) still kill VaultKit with no 204 — treat a missing or generic exit code as unknown too and verify before retrying. For `exec`, once the command starts and finishes, VaultKit exits with the command's own exit code unchanged (`128+N` if the command was killed by signal N; `0` means it succeeded). A command can itself exit with any code, including `200`–`204`, so scripts that must tell the phases apart should read stderr: VaultKit's own failures print `vaultkit-error: <code> — <reason>`, and whenever the command ran to completion stderr carries `vaultkit-child-exit: <code> (the command ran; this is the command's own exit code)`. `vaultkit-error: 201` means nothing was started; `vaultkit-error: 204` means the command was started and its outcome is unknown (and no `vaultkit-child-exit` line is printed); a `vaultkit-child-exit` line means the command ran to completion and returned that code.

### Password input

The password is read only from the dialog (macOS `osascript`, elsewhere tkinter). There is no `--password` flag, and no password is written to disk or logs. `--pass-fd` exists only for automated tests and integration; it is hidden from `--help`.

Input fields support the clipboard. Plain fields (username, metadata) have the full set: Cmd/Ctrl+C / V / X / A plus a right-click menu with Cut / Copy / Paste / Select All. Masked fields (secret, master password) keep Paste (Cmd/Ctrl+V or right-click -> Paste) and Select All so a long API key can be pasted straight in, but Cut and Copy are removed from the menu and their shortcuts are ignored -- the value stays out of the clipboard (and its history) unless the human reveals it and copies it elsewhere.

Every dialog has an optional timeout (`--timeout`, default 300 seconds) and shows `--requester` lines when supplied, labelled `(self-reported, not verified)` -- it is what the calling agent says, not an authenticated identity. Dialogs are drawn as a small Tk window on all platforms (inline eye icon in masked fields); on macOS, if tkinter cannot start, the built-in AppleScript dialog is used as a fallback (a Cancel click is recognised both as AppleScript error -128 and as `button returned` = "Cancel").

## Ciphertext format

```text
-----BEGIN VAULTKIT MESSAGE-----
<base64, 64 characters per line>
-----END VAULTKIT MESSAGE-----
```

The base64 payload is a JSON envelope: format version, `cred_id`, creation time, KDF name and parameters (scrypt N=32768, r=8, p=1, random 16-byte salt), cipher name (AES-256-GCM), nonce, and ciphertext. The ciphertext can be pasted into any Markdown code block or plain-text file; `unseal` accepts the surrounding BEGIN/END markers.

## Design

- Key derivation: scrypt (N=32768, r=8, p=1) → 256-bit key; fresh 16-byte salt per message.
- Encryption: AES-256-GCM; additional authenticated data is `vaultkit:v1:<cred_id>`, binding the record to its id.
- No configuration, no cache, no temporary files; input capped at 2 MiB.
- Scope is deliberately small: one record per ciphertext, one password per record.

## Security model and limitations

- **Trust boundary:** the person at the keyboard and the machine are trusted. A hostile process running as the same user can replace the script or forge a dialog; running the original code and checking the dialog prompt (it shows the `cred_id`) is the mitigation. Compare `SHA256SUMS` if you obtained the code from an untrusted channel.
- **Environment injection caveat:** `exec` passes the secret to the child process in its environment. The child command must not echo it or write it to logs; other processes running as the same user may be able to inspect process environments. This protects against leaking secrets into chat transcripts, agent context, command history and argv -- not against a hostile process with the same user privileges.
- **Display does not catch every look-alike:** the exec dialogs (one-time and `--from`) escape invisible characters and non-ASCII spaces so the shown text maps back to the real argv and quotes every argument, but it does not normalise printable look-alikes -- a combining sequence such as `e` + U+0301 and the precomposed `é` (U+00E9), or letters from other scripts (Cyrillic/Greek homoglyphs), can still render identically. Escaping them would break normal text in many languages, so read `--label`, the program name and the arguments carefully before approving.
- **No hardware-backed unlock yet:** Touch ID / Windows Hello are not implemented in 1.x.
- **GUI session required:** a headless machine or CI runner cannot show the dialog; run `unseal` on a machine with a desktop session.
- **No recovery:** if the password is lost, the ciphertext cannot be recovered.
- **Not a vault:** VaultKit does not manage storage or rotation for you. A simple practice is one ciphertext per credential id and one shared strong password stored in your own password manager.

## Testing

```bash
"<P>" selftest.py
```

The self-test covers round-trip encryption/decryption, wrong-password rejection, tamper detection, id binding, code-block inputs, CLI behaviour, the dialog wizard (via a fake `osascript` end-to-end on POSIX and an automated Tk toggle test), and runs on Windows as well (the tests feed passwords/values through temporary files there).

## License

MIT — see [LICENSE](LICENSE).

### Dialog language / 弹窗语言 (v1.5.0)

VaultKit selects the UI language from `LC_ALL`, `LC_MESSAGES`, `LANG`, then the Python platform locale (Chinese locales use Simplified Chinese; otherwise English). If detection is unavailable it safely defaults to English. An operator can explicitly use `--language zh-CN` or `--language en` before or after the subcommand, before the child command's `--`.

例如：`<P> vaultkit.py exec --language zh-CN --label "本次用途" -- <command...>`（只作语法示例）。中文弹窗区分“凭据值”（服务密码/API 密钥/一次性值）与“加密主密码”；录入采用步骤标题、重新输入确认，以及不显示凭据明文的保存摘要。申请方及用途为自行申报，并非认证身份。取消、超时、完整命令无法展示时的拒绝规则保持原状；参数原文及其引号/转义不会翻译。机器可读的 JSON、错误与退出标志、密文格式均保持不变。Tk 的遮罩、剪贴板保护、完整命令展开逻辑保持原有机制，AppleScript 短命令回退的按钮也本地化。

The Tk approval dialog requires at least an effective 640×480 display. Both collapsed and expanded layouts are measured before approval is shown; if the available geometry or font scaling would clip the contents or controls, VaultKit refuses with exit 203 rather than displaying an incomplete authorization. Use a larger desktop. Long prompts remain readable using a scrollable read-only view.

Before approval or expanding a command, Tk rechecks the current effective display dimensions and layout. An unsupported or newly clipped layout returns 203 without reading the typed value, saving, or launching a command; it does not fall back to another dialog backend. The effective minimum is 640×480; this is a safety threshold, not a guarantee every font-scaled layout fits at that size. A larger desktop may be required.

### Human-only private view (v1.6.0, not `unseal` stdout)

```sh
<P> vaultkit.py reveal /absolute/path/to/credential.vk --language zh-CN
# `view` is an alias; --remask-seconds 0 disables the optional timer.
```

Use this only when the human explicitly wants to see their previously stored credential in their own desktop session. The existing master-password dialog unlocks it in process, then a local Tk-only read-only secret field starts masked. Click the eye to show/hide; focus loss masks it again. The optional 120-second re-mask (15–300 seconds or 0) **never closes the window**; the human decides when to close. Long values can be horizontally scrolled; an unsafe screen/layout, headless/SSH/unsupported backend, or a value which cannot be represented exactly in a safe one-line field is refused. No AppleScript fallback, no stdin/password flags, no child process. The user may explicitly click **Copy password**; no automatic copy, keyboard copy/cut/paste or clipboard selection export. OS clipboard/history/sync tools may retain the copied value even after closing; no automatic clearing or claim of reliable clipboard erasure. Only the human may choose to reveal/copy. Do not screen-record, screenshot, inspect accessibility/clipboard or ask the human to send the value in chat. Standard stdout stays empty; no secret in diagnostics or file writes. A normal Close returns 0; cancel 201, wrong master password 200, unlock timeout 202, unavailable/unsafe view 203. `unseal` and its machine output remain unchanged. The value resides temporarily in process/Tk memory; closing masks/clears the widget and drops references, not a guarantee of secure memory erasure or protection against compromised desktop software.

Private reveal and its Tk-only master-password prompt use a protected callback error handler: unexpected Tk/Python callback failures (including eye/timer/focus/display/copy status and cleanup) are not formatted as tracebacks, mask/clear and close the window best-effort, and return generic 203. An intentional Copy may already have affected the clipboard before any later callback failure, so the error never promises it was not copied. A handled clipboard operation refusal reports “copy not confirmed” locally without exposing the exception, and does not auto-copy. No forced close during normal use; failure is the only additional shutdown path.
