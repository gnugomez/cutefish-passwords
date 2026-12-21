# Architecture

Passwords is a Cutefish application over one KDBX 4 file. The file is the
only store: there is no account, no server and no second copy of the
secrets. Other devices open the same file with their own programs, and a
file-sync tool the user picks carries it between them.

This document says how the code is divided and why it behaves as it does
where that is not obvious. What the application does for its user is in
the [README](../README.md); the exact rules are in the headers named here
and in their tests.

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
- **Nothing leaves without the user.** A browser or an app gets a secret
  only through a prompt the user answered, and nothing while locked.
- **Feels built in.** One instance, reachable from the application, the
  browsers and the desktop's keyring; it locks with the screen and asks
  for the password where it is needed.

## Processes

| Executable | Started by | What it does |
|---|---|---|
| `cutefish-passwords` | the user, or the session bus with `--background` | The application. Owns `org.cutefish.Passwords`; a second launch calls it and exits |
| `cutefish-passwords-browser-host` | a browser, as its native messaging host | Relays the extension's messages to the application's socket, starting the application over the bus when nothing listens |
| `cutefish-passwords-file-dialog` | the application, once per file dialog | Calls the portal's file chooser and prints the answer |

The application keeps running without a window while Browser Integration
or the Keyring is on, and otherwise ends with its window, after the last
save. `--config FILE` makes a separate instance with its own settings, bus
name, socket and backups.

The application makes itself non-dumpable in the first line of `main()`
(`src/hardening.h`): no other process of the user can attach to it or read
its memory, and the kernel writes no core file of it. The desktop portal
refuses callers it cannot inspect, which is why file dialogs run in the
helper. The helper holds nothing secret: its request travels in its
arguments (`filedialog/protocol.h`), its answer comes back on a pipe, and
it is ended when the database locks, the window closes or the application
quits. The browser host becomes non-dumpable after the application's first
answer; until then the application must be able to read its executable to
name it in the pairing prompt.

## Layers

Each layer is a static library in `src/<layer>` with tests in
`tests/<layer>`. A layer uses only the layers above it in this table.

| Layer | Uses | What it is |
|---|---|---|
| `model` | the standard library | The database in memory, plain data, headers only |
| `kdbx` | model, Botan, Expat, zlib | Bytes to a database and back |
| `vault` | model, kdbx, Botan | Rules over a database: one-time codes, password generation, search, editing, merging, importing, and the file on disk |
| `hardware` | Botan, libusb (optional) | Hardware keys' HMAC-SHA1 challenge-response, behind an interface tests fill with software keys |
| `app` | vault, hardware, toolkit base | The running session: lock state, background work, timers, clipboard, preferences, sync, the D-Bus service |
| `secrets` | app, Botan, toolkit base | The desktop keyring's D-Bus API and the portal's secret backend over a group of the database |
| `browser` | app, Botan | The browser extension's protocol over the session, its socket server, and the native messaging host |
| `ui` | app, toolkit | Views and windows |
| `filedialog` | toolkit base | The file dialog helper and its protocol |
| `shell` | ui, secrets, browser, filedialog's protocol | Controllers between the views, the session, the keyring and the browser server |

`src/main.cpp` wires them. Nothing below `app` knows the event loop, and
nothing below `ui` knows a view. Views are passive: they are given data,
draw it and raise signals, so each is testable without a database file.

Library code never asks where the user's home is. Every path, bus and
device list is handed in by `main.cpp` or `browser/host_main.cpp`, so a
test passes a temporary directory and cannot reach real data.

## The file

**Format** (`kdbx/kdbx.h`). KDBX 4.0 and 4.1 with every cipher, key
derivation and key file form the format allows; KDBX 3 is refused. Reading
is `readKdfParameters()`, `deriveKey()` (slow by design) and `read()`;
`write()` reuses the derived key, so a save costs no key derivation.
Elements the model has no field for are kept as XML and written back. The
writer refuses what the reader would refuse. New databases use Argon2id at
64 MiB, timed for about 0.75 s: phones open the same file with little
memory to spare.

**Editing** (`vault/editing.h`). Every change goes through here, so
timestamps, history, the recycle bin and deleted-object records are right
in one place.

**Saving** (`vault/storage.h`). A save writes a temporary file in the same
directory, syncs it, keeps the previous version as a backup and renames it
over the original. Where a folder refuses that (some network mounts), the
file is written in place behind a safety copy, read back and decrypted; if
that fails and the previous bytes cannot be restored, the copy is kept
beside the file and named to the user.

**Merging** (`vault/merge.h`). Two versions merge by UUID and modification
time, the loser of a conflict kept in the entry's history. States are
compared in a canonical form (`vault/digest.h`), because other programs
rewrite every entry on each save without changing its time; merging a
file that is only such a rewrite changes nothing. Removed custom data is
recorded (`vault/removals.h`) so an older copy does not bring it back. A
copy with broken UUIDs or another root is refused and the local database
left as it was.

**Synced folders.** The database's directory is watched. A save is
conditional on the bytes last read: a change in between is read, merged
and saved again. A file that reads as cut short is another program's
write in progress and is tried again with growing waits. Conflict copies
left by sync tools are offered for merging (`app::CopyMerger`) and then
moved to the backups, never deleted.

**Sync by commands** (`app::Syncer`). For a remote copy only a program
reaches, two command lines with `{file}` are kept in this computer's
settings, never in the database, where another device could change them.
They run without a shell, with a time limit. A sync downloads the other
copy into a private folder, merges it in, and uploads a private snapshot
only when this side has something the copy lacks. A failed download or
merge uploads nothing. The commands see only the encrypted file.

**Import** (`vault/csv.h`, `vault/import.h`). A CSV export or another
database is read, planned (additions, duplicates, rows that cannot be
imported) and shown, then applied as one edit. Another database is
imported into a group, not merged: a merge treats same-UUID entries as
one, which is right only for two copies of the same database.

## The session

`app::Session` is the one object the user interface, the browser server
and the keyring talk to. Its states are `NoDatabase`, `Locked`,
`Unlocking` and `Unlocked`.

- **Unlock** reads the file and derives the key on the thread pool, then
  hands the database to the event loop's thread, where all other access
  happens.
- **Edit** applies a change and schedules a save. There is no unsaved
  state for the user to manage.
- **Save** serializes on the event loop's thread and encrypts and writes
  on the thread pool.
- **External change** reloads and merges. A copy written by another
  program may ask for a heavier key derivation only within limits
  (`work::copyKdfAllowed`), since its parameters are unauthenticated until
  derived.
- **Lock** drops the database and the key: on request, after inactivity,
  when the session locks and before sleep, for which the application holds
  a delay inhibitor. Deadlines use the clock that counts sleep and are
  checked again on resume.
- **Change of key** (`Session::changeKey`) is kept only once its save is
  on disk; otherwise the key from before is put back and the caller told
  whether the file still opens as before. While the database has a
  password, the session itself checks the current one before any change.

`app::ClipboardGuard` copies a secret, marks it as one for clipboard
managers and clears it on a timer. Fields that can show a secret
(`ui::SecretField`) copy only through it. `app::Preferences` is the
settings file, mode 0600; it holds paths, the sync commands and view
state, never a password or key.

### Hardware keys

`hardware::HardwareKeys` lists keys and asks one for its answer over USB,
off the event loop, with no daemon; nothing is ever written to a key. The
challenge is the file's key-derivation seed, and every save takes a new
seed, so a save first asks the key and only then takes its snapshot. The
session never keeps an answer. Without the key a save waits with the edits
kept and is retried when a key is plugged in; the last save at lock goes
to a copy beside the file instead of waiting for a touch. A key that came
or went must derive the keys in use again before anything is written with
it.

### Unlocking with the system password

Off by default. With it on, locking keeps the hashed parts of the
composite key (never the password, never a hardware key's answer), sealed
under a random key held in the kernel's keyring of this process
(`app::KeptKeyStore`). Unlock then asks the system's authorization
service for the action `org.cutefish.passwords.unlock`
(`app::SystemAuthorizer`), and a hardware key is asked again.

- The first unlock after a start is always a real one, and the kept key
  expires on a clock that counts sleep.
- The key is forgotten when the system refuses, when the password or key
  file changes, when another database is opened, on quit, and before any
  sleep on a system that can hibernate, since a hibernation image would
  hold it.
- Where the system's rules would authorize without asking anyone, the
  feature is unavailable: a kept key would then open the database at any
  program's call.
- Nothing asks the system by itself. The window waits for Unlock…, and a
  browser's or an app's request first shows a card naming who asks.

What it gives away: a locked database opens for anyone at the session who
knows the system password, and root can take the kept parts at any time
while it is locked, which open the file and its backups until the password
changes.

## Windows

One window with three columns (categories and groups, the list, the
selected entry), or the unlock view in their place while locked. There are
two settings windows, both a `ui::SettingsWindow`: Settings holds what
belongs to the application and works locked; Database Settings holds what
belongs to the database and closes when it locks. Their pages are passive
`ui::SettingsPage`s; `shell::SettingsController` fills them, writes each
change at once and runs what needs a dialog.

Questions from outside the window (a browser, an app of the keyring, an
unlock either needs) are `ui::PromptDialog`s: centered, above other
windows, not movable. A prompt takes the focus as it maps, so keys and
clicks meant for another window can land in it. Each therefore ignores
whatever would confirm it for its first 0.8 s, pairing a browser is
confirmed only by a click, and no choice is made in advance. Text that
comes from a browser, a page or the database is shown through
`app::displayText`, which makes it one bounded line without control or
bidirectional characters.

## Browsers

With Browser Integration on, `shell::BrowserIntegration` runs
`browser::Server` on a socket in the user's runtime directory and writes a
native messaging manifest for each browser the user switches on. The
browser starts the host, which relays to the socket. The protocol is the
KeePassXC-Browser extension's; its identifiers live only in `src/browser`.

The server never releases a secret or changes the database on its own:
`shell::BrowserPrompter` asks for pairing, for access to a site's logins,
for saving, and for saving or using a passkey. The pairing prompt names
the program at the other end of the socket (`browser/peer_process.h`) and
warns when it is not the installed host. That is information, not
verification.

**While locked.** A locked database the integration was unlocked with
before still answers the extension as open (`ClientSession::handleVeiled`),
so that a request made by the user's gesture can ask for the unlock and
then carry on, in one step. For that, the database's hash and a digest of
each pairing's key are kept in the state directory, nothing derived from
an entry. A client must prove its pairing against the digests before it
can ask for an unlock; a page load alone never asks; a new pairing waits
for an unlock. After the user dismisses a prompt, the same question stays
away for a while, for that program longer.

**Limits.**

- The socket is shared by every process of the user. Connections and
  waiting questions are capped per process and in total.
- A pairing is a bearer key: the extension sends it to whoever answers
  the socket, so a program running as the user that takes the socket's
  place can collect it and use it as that browser.
- A passkey assertion carries the user-verified flag, as relying parties
  require, though the prompt's click only shows presence.
- A sign-in with no usable passkey is answered before any prompt, so that
  the extension can fall back to the browser's own passkeys. A page can
  thereby learn whether the database holds a passkey it names.

## Keyring

With the Keyring on, `shell::Keyring` serves the Secret Service API
(`org.freedesktop.secrets`) and the portal's secret backend from one group
of the database: an item is an entry, its attributes the entry's plain
fields. The group is the one the file names for it, else `Keyring` under
the root; the root and the recycle bin are never served. The browser
integration never sees that group and never saves into it.

`secrets::Server` takes the name only when no other program holds it, and
watches for it to become free. The setting writes a bus activation file in
the user's data directory so the application is started for the name, and
removes it only if it is its own. A sandboxed app's secret is released
only to the desktop portal.

A locked database is asked for once for all waiting apps, in the prompt
the browsers use (`shell::UnlockPrompt`), naming the app that asked.

### Which app may use an item

Each item lists the programs that may use it without asking
(`secrets/access.h`, kept in the entry's custom data); the program that
created it is on it. Searching and reading labels are never asked about;
reading a secret, changing it and deleting it are. A program not on the
list gets a card with Deny, Allow Once and Always Allow, which allows only
what was asked: reading alone, or reading and changing.

The program (`secrets/program.h`) is the executable behind the bus
connection, pinned by a process descriptor and found off the event loop.
For a shell, an interpreter or a launcher it is the first ancestor that is
none of these. Anything that cannot be told apart reliably is unknown, and
an unknown program is asked every time and never remembered: a generic
runtime, an interpreter given options, a process in another mount
namespace, one that started another program since it connected. A
sandboxed app is named by its sandbox's word and shown as unverified.

This keeps ordinary apps from reading each other's secrets unnoticed. It
cannot stop harmful software running as the same user, which can imitate
an allowed program in several ways; the card says so.

## Not built yet

- More than one open database.
- Moving a group from the window, though the session can.
- Naming the site in the unlock prompt: the extension's unlock request
  carries no address.
- A cap on what the browser socket reads per wake-up, which needs a change
  in the toolkit.
- Hardware keys over a smart card reader daemon or NFC.

## Tests

Three kinds, as in the other applications: logic tests, scenario tests
that drive a window through the toolkit's test driver, and layout tests.
Run them only through `ctest`: every test runs under the toolkit's
`isolate.py` (vendored in `tests/common/`), in namespaces of its own with
a scratch home, and on a private bus. A binary that uses the bus is marked
`BUS` and refuses to run on any other. Timers and clocks are injected, so
no test waits for real time. [AGENTS.md](../AGENTS.md) has the rules for
adding one.
