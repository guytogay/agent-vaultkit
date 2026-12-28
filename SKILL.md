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
python3 <path-to>/vaultkit.py capture --id CRED-<SYSTEM>-NN -o <file.vk> \
    --system "<service>" --kind <password|api_key|token|login> [--ask-username] \
    [--url <url>] [--scope "<scope>"] [--note "<note>"]
```

- The human types the username (if `--ask-username`) and the secret into native dialogs. The secret is sealed in memory and written straight to the `.vk` ciphertext; no plaintext file is created and the secret is never printed.
- Stdout shows only `cred_id`, `kind`, a short SHA-256 fingerprint and the output path. Report only those plus where you stored it.
- Store/register the ciphertext in your workflow (notes, config repo, etc.) exactly as for `seal`. Do not echo the secret.
- The dialog also asks the human for the master password (twice).

### Passing a one-time value (nothing is stored)

```bash
python3 <path-to>/vaultkit.py exec --label "<what it is for>" -- <command...>
```

- The dialog says the value is NOT saved and shows your `--label` (say clearly what it is for, e.g. "SSH OTP for server X").
- The value is placed only in the child process environment as `VAULTKIT_SECRET` (change with `--secret-env NAME`). It is never put in argv and never printed by VaultKit.
- Reference the variable inside the command (e.g. `sh -c '... "$VAULTKIT_SECRET" ...'`), never `echo` it. When the command exits the value is gone.
- Never run `seal` or `capture` on a one-time code.

### Using a stored credential without reading it

```bash
python3 <path-to>/vaultkit.py exec --label "<what it is for>" --from <file.vk> \
    [--user-env VAULTKIT_USER] -- <command...>
```

After the master-password dialog the record is decrypted in memory and only `secret` (and `username`, if `--user-env` is given) is injected into the child environment. Prefer this over `unseal` when the command can read environment variables, so the plaintext does not pass through your context.

## Reading a credential

1. Obtain the ciphertext text from wherever it is stored (a file or a fenced code block). When it comes from stdin, pipe it to `unseal -` instead of saving a copy:

   ```bash
   python3 <path-to>/vaultkit.py unseal <file-or->
   ```

2. The command opens a password dialog; after the human enters the password it prints the JSON record to stdout.
3. Parse the JSON and use `secret` / `username` (and any other fields you need) for this task.
4. In your summary, say only which `cred_id` was used and what it was used for. Do not echo the value.

## Storing a new credential

1. Prepare a JSON record: `cred_id`, `system`, `kind`, `username`, `secret`, `url`, `scope`, `updated`.
2. Pick a unique id (`CRED-<SYSTEM>-NN`) and run:

   ```bash
   python3 <path-to>/vaultkit.py seal <temp-json> -o <target.vk> --id <CRED-ID>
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

`0` success · `2` wrong password or modified ciphertext (stop and tell the user) · `130` cancelled by the user (stop) · `1` other error.

## If the tool is not available

Clone this repository (or download its files), install the dependency (`python3 -m pip install "cryptography>=44"`, or `--no-index --find-links wheels` if you have the bundled wheels), and run `python3 vaultkit.py`.
