---
name: vaultkit-credentials
description: Use VaultKit to encrypt or decrypt credential records. Use when a task needs to store a secret as ciphertext, or retrieve a stored secret after a human approves.
---

# VaultKit credential skill

## When to use

- You have a credential record (JSON) that must be stored as ciphertext.
- You need a secret from a VaultKit ciphertext block or file.

## Rules

1. The password is always entered by a human in the dialog. **Never** ask for the password in chat, put it in a command-line argument, or export it as an environment variable.
2. Never print or repeat a decrypted `secret`. Use it for the current task only; do not write it into notes, logs, or commits.
3. Keep the ciphertext identical wherever copies are stored; when rotating, replace every copy in the same step and compare their SHA-256.
4. If the dialog is cancelled or an error is reported, stop. Do not re-prompt in a loop to "try again"; tell the user what happened. Retry only when the user says so.
5. Do not modify the tool itself. Before running, verify `SHA256SUMS` from this repository.
6. Without a graphical login session (headless or cloud), do not call `unseal`; ask the user to run it on a machine with a desktop session.

## Required runtime selection (v1.6.1; before any human prompt)

- Select the device's **explicit previously validated interpreter path** `<P>`; never assume PATH `python3`, particularly macOS `/usr/bin/python3` (often Python 3.9/Tk 8.5). Run `<P> <path-to>/vaultkit.py runtime-check` after the SHA256SUMS check. Require exit 0 and `full_gui_eligible:true` for the full Tk UI. It only checks versions without opening a GUI; it is not proof of screen layout or a graphical login session. Reuse this explicit interpreter for the actual command; refresh the check when interpreter/tool version changes.
- Full GUI requires Python 3.10+, Tcl/Tk 8.6+ and `cryptography>=44` (prefer the device's previously validated Tk 9 runtime). If the check fails, stop before the prompt and identify the correct installed runtime; do not retry a blank dialog. On Mac a deliberately selected, already-supported safe short AppleScript fallback is separate, not a silent substitute for old Tk; complete previews and human-only reveal retain existing fail-closed restrictions.
- Keep the validated interpreter outside Vault in the device's managed runtime directory. A device owner may maintain a **stable, explicitly promoted local alias**, for example `$HOME/.shuangku/vaultkit-runtime/current/venv/bin/python` (macOS) or `$HOME/.shuangku/vaultkit-runtime/current/venv/Scripts/python.exe` (Windows). Promote it only after validating the actual GUI and local interpreter, and rerun `runtime-check` after a pointer/runtime/tool change. When this alias is not yet established, use the exact already-validated device path recorded in its runtime guide; do not guess or auto-install. Never install dependencies into the system Python or execute an arbitrary discovered interpreter. Replace `<P>` in examples below with its exact path.

## Decide: reusable credential vs one-time value (agent decides, do not ask)

Before you ask the human for anything, classify the value yourself:

| Value | Examples | What to do |
|---|---|---|
| **Reusable credential — store it** | passwords, username/password pairs, API keys, personal access tokens, SSH key passphrases, database connection strings, private-key passwords. Anything that is an account secret or will be needed again. | `capture` -> sealed record with a `CRED-...` id |
| **One-time value — never store it** | OTP / 2FA / SMS / e-mail verification codes, magic links, password-reset tokens, captcha answers, single-use invite codes, anything that expires in minutes or is explicitly one-time | `exec` (ephemeral dialog; nothing is written) |

- Do not ask "should I save this?" as a routine confirmation; decide from the table and state what you did in your summary (credential id, or "used once and not stored").
- Never ask the human to paste a secret, password or code into chat. Run the dialog command instead.
- If a human already pasted a secret into chat, tell them to rotate it.

### Storing a reusable credential from a dialog

```bash
<P> <path-to>/vaultkit.py capture --id CRED-<SYSTEM>-NN -o <file.vk> \
    --system "<service>" --kind <password|api_key|token|login> [--ask-username] \
    [--requester "<who is asking, e.g. your agent name>"] [--hint "<expected format, e.g. ghp_...>"] \
    [--url <url>] [--scope "<scope>"] [--note "<note>"] [--timeout 300] [--json]
```

- The flow is a small dialog wizard with step numbers, in this order: (1) username if `--ask-username`; (2) the secret (masked; your `--hint` is shown); (3) the master password, typed twice; (4) a summary page (cred_id, system, username, only the secret length, ciphertext fingerprint) with **Save / Cancel**.
- Invalid input re-opens the same dialog with the reason (secret empty, password under 8 characters, the two passwords differ) -- the human does not have to start over.
- Masked fields (secret, master password) show a small **eye icon inside the right edge of the input field**: click it to reveal what was typed (the icon becomes an eye with a slash; click again to hide). Non-secret fields (username) are typed in plain text. Masked fields accept clipboard paste (Cmd/Ctrl+V, or right-click -> Paste) and Select All, so long keys do not need to be typed by hand; Cut and Copy are disabled in masked fields so the value is not kept in the clipboard history.
- `--requester` is shown at the top of every dialog as "Requested by: ... (self-reported, not verified)": use it so the human knows which agent is asking. It is a label, not an authenticated identity. Caller-supplied dialog text (`--requester`, `--label`, `--hint`, `--system`) is forced onto one line: control and format characters (Unicode Cc/Cf/Zl/Zp -- newlines, bidi overrides, zero-width joiners, line/paragraph separators) become spaces, whitespace is collapsed and length is capped, so it cannot forge extra dialog lines or flip text direction. Use `--label` to say clearly what the credential is for; the unlock dialog lists every argument (see the `--from` section), so keep the label accurate.
- The human types in native dialogs. The secret is sealed in memory and written only after they click Save; no plaintext file is created and the secret is never printed.
- Stdout shows `cred_id`, `kind`, `username`, a short SHA-256 fingerprint and the output path. With `--json` stdout is a single JSON object `{cred_id, system, kind, username, path, bytes, sha256, sha256_full}`: `sha256` is the 16-character fingerprint for display, `sha256_full` is the full 64-character SHA-256 of the ciphertext file for integrity checks / registering in more than one store. Read the username from there instead of asking the human again; report only those fields plus where you stored it.
- Store/register the ciphertext in your workflow (notes, config repo, etc.) exactly as for `seal`. Do not echo the secret.
- `--timeout SEC` (default 300, 0 = no timeout) closes the dialog if the human does not answer; the exit code is then `202` and nothing is saved.

### Passing a one-time value (nothing is stored)

```bash
<P> <path-to>/vaultkit.py exec --label "<what it is for>" [--requester "<agent>"] [--hint "<format>"] \
    [--timeout 300] -- <command...>
```

- The dialog says the value is NOT saved and shows your `--label` (say clearly what it is for, e.g. "SSH OTP for server X"), plus `--requester`/`--hint` when given. Every dialog also shows the command that will run (`Will run: ...`) in the same format as `--from` below, with the `Show full command` expand view when the preview is truncated. Step numbers are shown when a username is also asked (`--ask-username --user-env NAME`); an empty value re-opens the dialog with the reason.
- The value is placed only in the child process environment as `VAULTKIT_SECRET` (change with `--secret-env NAME`). It is never put in argv and never printed by VaultKit.
- Reference the variable inside the command (e.g. `sh -c '... "$VAULTKIT_SECRET" ...'`), never `echo` it. When the command exits the value is gone.
- Never run `seal` or `capture` on a one-time code.

### Using a stored credential without reading it

```bash
<P> <path-to>/vaultkit.py exec --label "<what it is for>" --from <file.vk> \
    [--user-env VAULTKIT_USER] -- <command...>
```

The unlock dialog shows the credential id, your `--label` as **Purpose (self-reported by requester)** and what will run in the same format as the one-time dialogs: `Will run: "<full program argv[0]>" (N args): "<arg1>" "<arg2>" ...` -- the full program path as given (never just its basename), the argument count and every argument double-quoted with explicit boundaries (`["a b","c"]` and `["a","b c"]` display differently; `/usr/bin/tool` and `/tmp/tool` display differently). Inside quotes `\` becomes `\\`, `"` becomes `\"`, and invisible/formatting characters (Unicode Cc/Cf/Zl/Zp, non-ASCII space separators such as U+00A0 / U+2000-U+200A / U+3000, Default_Ignorable ranges such as variation selectors U+FE0F and Hangul fillers, plus BRAILLE PATTERN BLANK U+2800) are written as visible `\uXXXX` escapes (ASCII space, CJK and emoji bases unchanged), so the display is unambiguous and reversible; known limit: printable look-alikes (e + U+0301 vs precomposed é, homoglyph letters) are not escaped and can still render alike. A short command's preview is the complete command. Each argument is cut at 32 characters (program at 40) with `…(+N chars)` counting hidden original characters and never splitting an escape; only if the preview passes 480 characters are the rest summarised explicitly as `… (+K more args, +M chars not shown)`. When anything was cut, a `Show full command` toggle opens a scrollable read-only view of the complete quoted program path and every argument numbered, no length cap; if the dialog backend cannot show that view (the AppleScript fallback has none), VaultKit refuses to authorize (exit `203`, no dialog, nothing runs) rather than asking for approval without the complete command. Plus your `--requester` (marked self-reported) -- say clearly in `--label` what the credential is for (e.g. "call example API"). After the master-password dialog the record is decrypted in memory and only `secret` (and `username`, if `--user-env` is given) is injected into the child environment. `--user-env` and `--secret-env` must be different names; if they match VaultKit refuses before opening any dialog (exit `203`). Prefer this over `unseal` when the command can read environment variables, so the plaintext does not pass through your context. A wrong password re-opens the dialog with an attempt notice (3 attempts, then exit `200`).

## Reading a credential

1. Obtain the ciphertext text from wherever it is stored (a file or a fenced code block). When it comes from stdin, pipe it to `unseal -` instead of saving a copy:

   ```bash
   <P> <path-to>/vaultkit.py unseal <file-or->
   ```

2. The command opens a password dialog; after the human enters the password it prints the JSON record to stdout.
3. Parse the JSON and use `secret` / `username` (and any other fields you need) for this task.
4. In your summary, say only which `cred_id` was used and what it was used for. Do not echo the value.

## Storing a new credential

1. Prepare a JSON record: `cred_id`, `system`, `kind`, `username`, `secret`, `url`, `scope`, `updated`.
2. Pick a unique id (`CRED-<SYSTEM>-NN`) and run:

   ```bash
   <P> <path-to>/vaultkit.py seal <temp-json> -o <target.vk> --id <CRED-ID>
   ```

   The dialog asks the human for the password twice.
3. On success, delete the temporary plaintext file immediately. Store the ciphertext text in the places your workflow uses (and record where it lives, with its `cred_id`).
4. Report back the `cred_id` and locations. Do not include the secret.

## Rotating a credential

1. `unseal` the old ciphertext (human enters the password). Change only the fields that must change; keep the rest and update `updated`.
2. Write the new JSON to a private temporary file (mode 600), `seal` it to a new file with the same `--id`, then delete the temp file.
3. Replace every stored copy of the ciphertext with the new text; verify the copies match and the new ciphertext decrypts.
4. Update wherever the credential is registered (owner, last-verified date). Report only the `cred_id` and what changed by field name.

Rotating the shared password (not the values) means repeating `unseal` + `seal` for every ciphertext; do not announce the switch until all are migrated.

## Exit codes

VaultKit's own outcomes use the `200`–`204` block. A command may itself exit with any code (including these), so tell the phases apart by the stderr lines below, not by the exit code alone:

- `0` success (for `exec`: the command ran and returned 0)
- `200` wrong password or modified ciphertext after 3 attempts (stop and tell the user)
- `201` cancelled before any command was started / Save was not clicked (stop)
- `202` a dialog timed out (`--timeout`; nothing was saved, no command started)
- `203` VaultKit error (bad arguments, unreadable file, target exists, command not found, refusal to authorize because the full command cannot be shown; nothing was saved / command not started)
- `204` (`exec` only) the command was started and then interrupted: its result is **UNKNOWN** and it may still be running — verify its effect before retrying; no `vaultkit-child-exit` line is printed. VaultKit catches `SIGINT` (Ctrl+C), `SIGTERM` and `SIGHUP` on POSIX (and `SIGINT` / `SIGBREAK` where available on Windows) while the child runs, and the message includes the child pid and signal. Uncatchable kills (`SIGKILL`, forced `TerminateProcess`, power loss, a console close the OS does not deliver as a catchable signal) leave no chance to report 204 — treat a missing or generic exit code as unknown too and verify before retrying
- `exec` only: once the command starts, VaultKit exits with the command's own exit code unchanged (`128+N` if killed by signal N). A command can itself exit with any code, including `200`–`204`, so tell the phases apart by these stderr lines rather than by the exit code alone:
  - VaultKit's own failures print `vaultkit-error: <code> — <reason>` (matches the `200`–`204` exit code; for `200`–`203` nothing was saved and no command started; for `204` the command was started and its outcome is unknown)
  - whenever the command ran to completion, stderr ends with `vaultkit-child-exit: <code> (the command ran; this is the command's own exit code)` (even when the code is `0`, `4` or `202`); `vaultkit-error: 204` has no such line (outcome unknown), and `vaultkit-error: 201` means nothing was started

## If the tool is not available

Clone this repository (or download its files), install the dependency (`"<P>" -m pip install "cryptography>=44"`, or `--no-index --find-links wheels` if you have the bundled wheels), and run `<P> vaultkit.py runtime-check` first, followed by `<P> vaultkit.py` with the same verified interpreter.

## Dialog language / 弹窗语言

The human-facing dialogs use Chinese for a Chinese locale, otherwise English. Pass `--language zh-CN` or `--language en` on seal/unseal/capture/exec (before the child command's `--`) to choose explicitly. The UI distinguishes the service credential value from the encryption master password; requester and purpose are self-reported. The machine-readable stdout/stderr protocol, exit codes, cryptography and command argument safety rules above are unchanged. Do not translate or alter the actual values and arguments.

### Human explicitly wants to view an existing credential (v1.6.0)

Prefer `vaultkit.py reveal <local-ciphertext-file> --language zh-CN` (`view` alias) over `unseal` for a human's private viewing request. The human alone enters the master password, decides whether to reveal or click the explicit Copy password button, and chooses when to close; no forced view timeout. Never inspect the revealed field, clipboard, screenshot, accessibility output or plaintext; do not request them in chat. Warn that an intentional copy may remain in OS clipboard/history. No GUI/SSH, unsupported backend or unsafe layout refuses. The candidate must not be used before formal deployment is independently verified. Machine `unseal`/`exec` behavior remains unchanged.
Private reveal and its Tk-only unlock must fail closed on unexpected callback errors without exposing exception text or traceback; generic 203 means local view failed, and an intentional Copy may already remain in the OS clipboard/history. Do not infer successful view or no-copy from a failed callback.
