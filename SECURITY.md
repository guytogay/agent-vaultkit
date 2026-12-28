# Security Policy

## Supported versions

The latest 1.x release receives security fixes.

## Reporting a vulnerability

Please report security issues **privately** through GitHub's private vulnerability reporting: open the **Security** tab of this repository and choose **Report a vulnerability**. Do not open a public issue for a suspected vulnerability.

Include:

- VaultKit version and how you obtained it (release / commit)
- Operating system and Python version
- Steps to reproduce, and the impact you observed

This is a small volunteer-maintained project; a response may take a few days.

## Scope and known limitations

VaultKit is a local CLI. It assumes the machine and the person at the dialog are trusted. It does not defend against a hostile process running with the same user privileges, which can replace the script or display a fake dialog. See the "Security model and limitations" section of the README for the intended trust boundary.

## Secret injection (`exec`)

`exec` hands a secret to a child process through environment variables. The launched command must not print or log that variable. Other processes running as the same user may be able to read process environments; the goal is to keep values out of chat transcripts, prompts and argv, not to isolate processes from the same user.
