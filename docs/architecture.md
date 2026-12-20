# Architecture

Passwords is a Cutefish application over one KDBX 4 file. The file is the
only store: there is no account, no server and no second copy of the
secrets. Other devices open the same file with their own programs, and a
file-sync tool the user picks carries it between them.

## Principles

- **The file belongs to the user.** Whatever another program stored in it
  survives a read and a write here, including fields this application does
  not show.
- **Never lose the file.** Saves are atomic, keep the previous version, and
  never overwrite a change made elsewhere without merging it.
- **Primitives from a library.** Ciphers, hashes and key derivation come
  from Botan. This code implements the container format only.
- **Secrets stay short-lived.** A locked database holds no decrypted
  content. Copied secrets leave the clipboard on a timer.
- **Feels built in.** One instance, reachable from the menu bar, a keyboard
  shortcut and the application itself; it locks with the screen.

## Layers

Each layer is a static library in `src/<layer>` with tests in
`tests/<layer>`. A layer uses only the layers above it in this table.

| Layer | Target | Uses | What it is |
|---|---|---|---|
| `model` | `passwords-model` | the standard library | The database in memory, plain data, headers only |
| `kdbx` | `passwords-kdbx` | model, Botan, Expat, zlib | Bytes to a database and back |
| `vault` | `passwords-vault` | model, kdbx, Botan | Rules over a database: one-time codes, password generation, search, editing, merging, and the file on disk |
| `app` | `passwords-app` | vault, toolkit base | The running session: lock state, background work, timers, clipboard, preferences, the D-Bus service |
| `ui` | `passwords-ui` | app, toolkit | Views and windows |

`src/main.cpp` wires them. Nothing below `app` knows the event loop, and
nothing below `ui` knows a view.

Library code never asks where the user's home is. Every path, the
preferences file included, is handed in by `main.cpp`, so a test passes a
temporary directory and cannot reach real data.

## kdbx

`kdbx/kdbx.h` is the whole interface. Reading is `readKdfParameters()`,
`deriveKey()` (slow by design, about a second) and `read()` with the
transformed key; writing is `write()` with the transformed key kept from
reading, so a save costs no key derivation.

Supported: KDBX 4.0 and 4.1; AES-256-CBC, ChaCha20 and Twofish-CBC;
Argon2d, Argon2id and AES-KDF; gzip or none; password and key file in the
XML (1.0 and 2.0), 32-byte, 64-hex and any-file forms. KDBX 3 and older are
refused with `UnsupportedVersion`.

Every write takes a new master seed, encryption nonce and inner stream key.
Elements the model has no field for are kept as XML and written back.

## vault

- `vault/totp.h`: RFC 6238 codes from an `otpauth://` URI in the entry's
  `otp` field, and from the older seed-and-settings field pair.
- `vault/generator.h`: random passwords from the system generator.
- `vault/search.h`: ranks entries for a query.
- `vault/editing.h`: every change to a database goes through here, so
  timestamps, history, the recycle bin and deleted-object records are right
  in one place.
- `vault/merge.h`: merges two versions of a database by UUID and
  modification time, keeping the loser of a conflict in the entry's history.
- `vault/storage.h`: reads the file, and saves it by writing a temporary
  file in the same directory, syncing it, keeping the previous version as a
  backup and renaming over the original.

## app

`app::Session` is the one object the user interface talks to. Its states are
`NoDatabase`, `Locked`, `Unlocking` and `Unlocked`.

- **Unlock** reads the file and derives the key on the thread pool, then
  hands the database to the event loop's thread, where all other access
  happens.
- **Edit** applies a change through `vault/editing.h` and schedules a save.
  There is no unsaved state for the user to manage.
- **Save** serializes on the event loop's thread and encrypts and writes on
  the thread pool. If the file changed on disk since it was read, the two
  versions are merged first.
- **External change**, from the file watcher, reloads and merges. The
  session keeps the composite key beside the transformed one, because
  another program may give the file a new key-derivation seed when it
  saves; the key is then derived again, off the event loop.
- **Lock** drops the database and the key. It happens on request, after
  inactivity, and when the session locks or the machine goes to sleep.

`app::ClipboardGuard` copies a secret, marks it as one for clipboard
managers, and clears it after a time if the clipboard still holds it.
`app::Preferences` is the settings file. `app::Service` owns
`org.cutefish.Passwords` on the session bus: a second launch calls it and
exits.

## ui

One window, three columns: categories and groups, the entries of the
selection filtered by the search field, and the selected entry. A locked
database shows the unlock view in place of the columns.

Views are passive: they are given data, draw it, and raise signals. The
window connects them to the session. This keeps each view testable without
a database file.

A status item in the menu bar opens a search popup over the same session;
`cutefish-passwords --quick` opens the same popup from a keyboard shortcut.

## Not built yet

- Filling logins in web browsers, through a native-messaging host over the
  session.
- Serving the Secret Service API from the database.
- Passkeys and unlocking with a fingerprint.

## Tests

Three kinds, as in the other applications: logic tests with no toolkit
user interface, scenario tests that drive a window through the toolkit's
test driver, and layout tests. Run them only through `ctest`.
