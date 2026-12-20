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
| `browser` | `passwords-browser` | app, Botan | The browser extension's protocol over the session, its socket server, and the native messaging host it starts |
| `ui` | `passwords-ui` | app, toolkit | Views and windows |
| `shell` | `passwords-shell` | ui, browser | The running application: controllers between the views, the session and the browser server |

`passwords-browser-fields` is a small part of `browser` that only needs
`model`: which fields hold further websites and passkeys. `ui` uses it to
show and hide them without depending on the protocol.

`src/main.cpp` wires them. Nothing below `app` knows the event loop, and
nothing below `ui` knows a view.

Library code never asks where the user's home is. Every path, the
preferences file included, is handed in by `main.cpp`, so a test passes a
temporary directory and cannot reach real data.

## kdbx

`kdbx/kdbx.h` is the whole interface. Reading is `readKdfParameters()`,
`deriveKey()` (slow by design) and `read()` with the transformed key;
writing is `write()` with the transformed key kept from reading, so a save
costs no key derivation.

New databases use Argon2id with 16 MiB, parallelism 2 and 500 passes,
about half a second on a current desktop processor. The memory is small
because phones open the same file in autofill extensions with little
memory to spare; `kRecommendedMaxArgon2Memory` (64 MiB) is the figure to
warn above.

A database that other devices also protect with a hardware key's
challenge-response looks exactly like one opened with the wrong password:
nothing in the file tells them apart.

Supported: KDBX 4.0 and 4.1; AES-256-CBC, ChaCha20 and Twofish-CBC;
Argon2d, Argon2id and AES-KDF; gzip or none; password and key file in the
XML (1.0 and 2.0), 32-byte, 64-hex and any-file forms. KDBX 3 and older are
refused with `UnsupportedVersion`.

Every write takes a new master seed, encryption nonce and inner stream key.
Elements the model has no field for are kept as XML and written back.

## vault

- `vault/totp.h`: RFC 6238 codes from an `otpauth://` URI in the entry's
  `otp` field, else from the `TimeOtp-*` fields, else from the older
  seed-and-settings pair. `setTotp()` and `clearTotp()` do all writing: only
  the `otp` field is written, and every other form is removed with it.
- `vault/generator.h`: random passwords from the system generator.
- `vault/search.h`: ranks entries for a query.
- `vault/editing.h`: every change to a database goes through here, so
  timestamps, history, the recycle bin and deleted-object records are right
  in one place. A change of custom data alone, or of the form alone, makes
  no history item.
- `vault/merge.h`: merges two versions of a database by UUID and
  modification time, keeping the loser of a conflict in the entry's history.
  States are compared in a canonical form (`vault/digest.h`), because other
  programs rewrite every entry on each save without changing its time:
  tags, fields, custom data and attachments in their own order, protection
  of the standard fields and attachments reset, empty fields and unknown
  XML dropped, and so on. Of two equal states the richer form is kept, the
  local one when neither is richer, so merging a file that is only a
  rewrite of what is held changes nothing and is not saved back. The
  database's own custom data converges item by item on its timestamp; a
  difference there alone is no change, as some programs rewrite an item on
  every save. A group whose placements would form a cycle goes to the root,
  moved one second after its newest placement, so merging again keeps it
  there.
- `vault/storage.h`: reads the file, and saves it by writing a temporary
  file in the same directory, syncing it, keeping the previous version as a
  backup and renaming over the original. The backup goes beside the file,
  or into a backup directory outside the synced folder when one is given
  (`SessionEnvironment::backupDirectory`). Conflict copies always go beside
  the file, named `<name>.unmerged-<time>.kdbx`.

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

`app::CopyMerger` finds the copies beside the database that may hold edits
it lacks (the unmerged copies a save writes, and the conflict files of sync
services), and on the user's word merges them, reading each off the event
loop with the keys in use; once the database is saved with what they held
they move to the backup directory. Nothing is deleted, and a copy that
does not open stays where it is.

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

## Browsers

With the Browser Integration setting on, `shell::BrowserIntegration` runs
`browser::Server` on `<runtime directory>/cutefish-passwords/browser.socket`
(another settings file given with `--config` gets a socket of its own,
named by the same hash as its bus name). Each browser found under the home
directory gets its own switch, which writes or removes the native messaging
manifest naming `cutefish-passwords-browser-host`; another program's
manifest is replaced only after the user confirms, and removing ours never
puts it back. Sites match by registrable domain when the system's public
suffix list is installed.

The server never releases a secret or changes the database on its own.
`shell::BrowserPrompter` asks the user in a small window per question
(pairing, access to a site's logins, saving a login, a new group, saving or
using a passkey). Each is a new toplevel kept above other windows, because
the compositor focuses a window as it maps and gives no other way to take
the focus from the browser; while one waits the menu bar item shows a dot,
and a press on it brings the oldest back. A question the browser withdraws
closes its window. When a browser asks for the locked database, the unlock
form opens in a window of its own unless the main window is in front.

## Not built yet

- Serving the Secret Service API from the database.
- Unlocking with a fingerprint or a hardware key.

## Tests

Three kinds, as in the other applications: logic tests with no toolkit
user interface, scenario tests that drive a window through the toolkit's
test driver, and layout tests. Run them only through `ctest`.
