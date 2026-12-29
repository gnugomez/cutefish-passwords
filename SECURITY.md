# Security

## Reporting a problem

If you find a vulnerability please don't open a public issue. Use
**Report a vulnerability** in the repository's Security tab, so that it can be
fixed before everyone knows about it. Never attach a real database or a real
password, a new database that shows the problem is enough.

Fixes go into a new release, older ones don't get them.

## What it protects

Passwords protects the database file when someone else gets hold of it, and
your secrets from the other users of the computer. It can't protect you from
malware running as your own user.

- Ciphers, hashes, key derivation and random numbers come from Botan. This
  project only implements the KDBX format on top of it.
- When the database is locked there's no decrypted content in memory.
- Other programs running as you can't debug the application or read its memory,
  and the kernel doesn't write core dumps of it. Root still can read its
  memory.
- Nothing is given to a browser while the database is locked, or before you
  allowed that site.

## What it doesn't

- **Malware running as you** can read a password you copied, change the
  settings (including the sync commands, which are programs that Passwords
  runs) or pretend to be an app you already allowed in the keyring. Asking
  before an app uses another app's secret keeps normal apps apart, it won't
  stop a malicious one.
- **Browser pairing** is a key that the extension sends to whoever is listening
  on the socket. A program running as you that takes the socket's place can get
  that key and act as your browser.
- **Unlock with System Password** makes locking weaker. The key stays in
  memory, encrypted with another key that the kernel keeps, so anyone who knows
  your system password can open the database from your session, and root can
  get the key even while it's locked. That's why it's off by default.
- **Old backups** open with the password they were written with, so changing
  the password doesn't protect the copies you already had.

## Dependencies

The libraries we depend on come from the distribution, and so do their security
updates. A [workflow](.github/workflows/advisories.yml) checks every day if
there are new advisories for them in Debian 13, and fails when there's one that
nobody has reviewed. If it doesn't affect Passwords, add it to
[`.github/advisories-reviewed.txt`](.github/advisories-reviewed.txt) with the
reason. Dependabot keeps the GitHub Actions up to date.
