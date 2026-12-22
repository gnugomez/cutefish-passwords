# Passwords

The password manager of Cutefish Desktop. It keeps logins, one-time
codes, passkeys, notes and attachments in one encrypted KDBX 4 file that
you own, so the same file opens in other programs that read the format,
on any device, and a sync folder of your choice carries it between them.

<img src="screenshots/passwords.png" alt="Passwords" width="920">

- Categories (All, Favorites, Passkeys, Codes, Security, Recently
  Deleted), the database's groups and tags, search and sorting.
- One-time codes (RFC 6238) from `otpauth://` URIs and the older field
  forms; a security view of weak and reused passwords, worked out from
  the database alone, offline.
- A [password generator](#generator), of random words that are easy to
  read and type or of random characters.
- Unlock with a password, a key file, a hardware key's HMAC-SHA1
  challenge-response, or a combination. The locked window asks for the
  password; the key file and hardware key are under More Options, and
  show at once when the database uses one.
- Every change is saved at once. Saves are atomic, keep previous versions
  as backups and merge a change made by another program or device instead
  of overwriting it. Conflict copies left by sync tools are offered for
  merging.
- Locks after a time of inactivity, when the screen locks and before
  sleep (the machine waits for the lock, for as long as the system
  allows a program to delay it). Time asleep counts towards the
  inactivity lock. Copied passwords leave the clipboard after 30 seconds
  by default.
- Optional: after the first unlock, a locked database opens again with
  your system password, for a time you choose (an hour to a week, or until
  you quit). A hardware key is still asked for.
- Optional: syncing with a copy that only a command reaches, such as
  a cloud drive's client: a download and an upload command with
  `{file}`, set in Database Settings, Sync. A sync downloads the other
  copy, merges it in and uploads the result when this side has changes;
  nothing is uploaded when the download fails.
- Optional: serving the browser extension, and serving the desktop's
  keyring (the Secret Service API) from one group of the database. A
  locked database stays connected for the extension: filling in, saving
  or using a passkey asks to unlock it and then carries on.
- Import from another password app's CSV export or from another KDBX
  database, with a summary before anything changes; Save a Copy as KDBX.

One database is open at a time.

<img src="screenshots/security.png" alt="The security view, in the dark theme" width="920">

## Dependencies

[cutefish-toolkit](https://github.com/cutefishos/cutefish-toolkit), which
has to be built and installed first; Botan 3, Expat, zlib and, for
hardware keys, libusb; the public suffix list at run time; GoogleTest for
the tests. On Arch Linux, all but the toolkit:

```sh
sudo pacman -S --needed cmake ninja botan expat zlib libusb publicsuffix-list gtest
```

Configure with `-DPASSWORDS_HARDWARE_KEYS=OFF` to build without libusb
and without hardware key support.

## Build and install

```sh
cmake -B build -G Ninja -DCMAKE_INSTALL_PREFIX=/usr
cmake --build build
sudo cmake --install build
```

This installs `cutefish-passwords`, the browser host
`<libexecdir>/cutefish-passwords-browser-host`, the desktop file, the
D-Bus activation file for `org.cutefish.Passwords`, the polkit action
`org.cutefish.passwords.unlock`, the icons, the translations and the word
lists' license.

## Tests

```sh
cmake -B build-tests -G Ninja -DBUILD_TESTING=ON
cmake --build build-tests
ctest --test-dir build-tests --output-on-failure
```

Run the tests only through `ctest`: it runs each test in namespaces of
its own with a scratch home and `/tmp`, and starts the private bus some of
them need (the toolkit's `isolate.py`, in `tests/common/`, needs
unprivileged user namespaces). `-DPASSWORDS_CAPTURE_DIRECTORY=<dir>` adds
tests that render the windows to pictures in that directory, and
`-DPASSWORDS_BENCHMARKS=ON` adds the vault benchmark.

## Use

Only one instance runs; starting it again raises its window.

- `cutefish-passwords --config FILE` keeps its settings in FILE and runs
  as a separate instance, with its own bus name, browser socket and
  backups.

Closing the window quits, after the last save, unless Browser Integration
or the Keyring is on; then it keeps running without a window to answer
them.

The window's header has the generator, sorting and New Password over the
list, and Edit, the search field and Lock over the entry. Settings,
Database Settings and importing are in the menu bar.

### Generator

<img src="screenshots/generator-words.png" alt="The generator's options for words" width="360"> <img src="screenshots/generator-characters.png" alt="The generator's options for characters" width="360">

Open it from the header, from File > Password Generator, or beside the
password while editing an entry, where Use Password fills it in. Its
options are remembered. The password is shown with its capitals, digits
and symbols in colours of their own, for when it has to be typed.

- Words: three to ten random words from a list of long, short or distinct
  ones, with the separator and casing of your choice. Also Add puts a
  character of each chosen kind inside a word, Hackerify swaps letters for
  digits in one word or in every word, and Add Salt adds four random
  characters.
- Characters: the length, the kinds of characters, and any to leave out;
  look-alikes such as `0` and `O` are avoided unless you allow them.

The strength shown counts only what is drawn at random: swapped letters,
which are easy to guess, add nothing to it.

### Browsers

Turn on Settings > Browsers > Browser Integration, then switch on each browser
found. That writes a native messaging manifest into the browser's
directory naming `cutefish-passwords-browser-host`. Install the
KeePassXC-Browser extension in the browser and connect it; Passwords shows
which program asks, warns when it is not the installed host, and connects
only when you click Connect (Return never does). It asks again before a
site's logins are first released, and no prompt takes a key or click in
its first moment on screen. While the database is locked, a paired browser
still sees it as open, and a click on the extension's field icon shows an
unlock prompt; connecting a new browser waits for an unlock.

### Keyring

Turn on Settings > Keyring to serve other programs' secrets from the
database's `Keyring` group (or the group the file names for its keyring),
and the portal's secret backend for sandboxed
apps. Passwords takes the name `org.freedesktop.secrets` only when no
other program holds it; the setting shows which program does and how to
stop it. "Import from the Current Keyring…" copies the other keyring's
items first; that keyring keeps its own. While the database is unlocked,
programs read their items without a prompt, as with other keyrings; while
it is locked, the first request shows an unlock prompt naming the
program. While the keyring is on, the browser extension is never offered
anything from its group and never saves into it.

### Importing

File > Import Passwords… (or Database Settings > Import & Export) takes:

- A CSV export with a header row. The columns of the common exports
  (Title, URL, Username, Password, Notes, OTPAuth) are recognised by
  name; for any other file you choose what each column holds, with a
  preview whose passwords are masked.
- Another KDBX 4 database, opened with its own password, key file and
  hardware key. Its entries keep their history, attachments, custom
  fields and times, under copies of its groups.

The summary shows how many items are new, how many are already in the
database (same site and user name) and what to do with those, which rows
can't be imported and why, and the group the items go to: a new group
named after the file unless you choose another. Nothing is written until
Import, and then in one save that keeps a backup as usual. A CSV file
holds every password unprotected: afterwards Passwords offers to move it
to the trash. Passkeys can't be exported to CSV; add them again on each
site.

There is no CSV export. Database Settings > Import & Export > Save a Copy
writes a KDBX copy that opens with the same password and key.

### Settings

Settings (Control+comma) holds what belongs to the application: which
database file it opens, locking, the clipboard, the list's look (Compact
List shows more items in smaller, single-line rows), how files are saved,
browsers and the keyring. Database Settings (Control+Shift+comma, or
Settings > General > Database Settings) holds what belongs to the database
and needs it unlocked: its name, its password, its key file, its hardware
key, the browsers paired with it, and importing and saving a copy.

Change Password asks for the current password and the new one twice. A key
file can be added (an existing file, or a new one Passwords makes),
replaced or removed, and a hardware key added or removed; each of these,
and Strengthen, first asks for the current password, unless the database
has none. Each change is saved at
once, and is kept only if the save succeeds; otherwise the database still
opens as before, or, when that is not certain (the database locked while
the change was being written and the last save failed), the message says
so and a new key file is kept. Keep a copy of a key file apart from the
database: without it the database can't be opened.

New databases derive their key with Argon2id at 64 MiB, timed for about
three quarters of a second on this computer. Security says when a
database's key derivation is weak, with Strengthen to give it those
settings, or heavier than some phones can open.

Unlock with System Password (Settings > General > Locking, off by
default) keeps the database's key while it is locked, so that Unlock asks
for the password you log in with instead. The first unlock after starting
is always with the database's password; the kept key is forgotten after
the time set in Ask for the Database Password Again After, when the
switch goes off, when the password or key file changes, when another
database is opened, when the system password is refused, before the
computer sleeps where it can hibernate (a hibernation would write it to
disk), and on quit. It is kept until an unlock with it succeeds, so a
missing hardware key does not cost it. It needs the kernel's keyring and
the system's authentication service (polkit) with its agent running, and
a system whose rules ask for your password: where they would unlock
without asking, it is unavailable. The switch says why it is unavailable.
Nothing asks for the system password by itself: the window waits for
Unlock, and a browser's or an app's request first shows a card naming
who asks, with Unlock.

### Hardware keys

Keys with HMAC-SHA1 challenge-response in slot 1 or 2 are reached
directly over USB; no daemon is needed. The device must be accessible to
your user, which the system's device rules provide for keys whose smart
card interface is enabled. Nothing is ever written to a key.

## Files

| What | Where |
|---|---|
| Settings | `~/.config/cutefish/passwords.conf` |
| Backups | `~/.local/state/cutefish-passwords/backups`, or the folder chosen in Settings |
| Browser socket | `$XDG_RUNTIME_DIR/cutefish-passwords/browser.socket` |
| Keyring activation | `~/.local/share/dbus-1/services/org.freedesktop.secrets.service`, while the Keyring is on |
| Unmerged copies | `<database>.unmerged-<time>.kdbx`, beside the database |

The settings file holds paths, the hardware key's serial and slot, the
sync commands and view state, never a password or key. It is readable by
you only (mode 0600).

## Compatibility

Reads and writes KDBX 4.0 and 4.1: AES-256, ChaCha20 and Twofish;
Argon2d, Argon2id and AES-KDF; key files in XML 1.0 and 2.0, 32-byte,
64-hex and any-file forms. KDBX 3 files are refused; open and save them
once in another program to convert them. Fields and XML elements this
application does not show are kept.

## Security

- Ciphers, hashes and key derivation come from Botan; this code
  implements only the container format.
- A locked database holds no decrypted content in memory.
- The browser socket accepts only your own user's processes; nothing is
  released to a browser without a prompt, and nothing is released while
  locked. A pairing is a key the extension sends to whoever answers the
  socket: a program running as you that takes the socket's place can
  collect it and use it as that browser.
- Any program running as you can read the Keyring group while the
  database is unlocked. The application's process cannot be debugged or
  have its memory read by other programs running as you, whatever the
  system's ptrace policy; root still can. Its file dialogs run in a small
  helper process, which holds nothing secret, because the desktop portal
  refuses a process that cannot be inspected. Passwords protects the file
  at rest and from other users, not from malware running in your session:
  such a program can still read the Keyring group or a copied password,
  or change its settings, such as the sync commands it runs.
- The kernel writes no core file of the application and hands none to a
  crash collector.
- With Unlock with System Password on, locking is weaker: the key stays
  in the process, encrypted under a key kept in the kernel's keyring for
  this process only, and anyone who knows your system password can open
  the locked database in your session. Root can read it at any time while
  locked, as it could read an unlocked database: what it gets opens the
  file and its backups. It is
  forgotten before a sleep that may write memory to disk, and it is
  unavailable where the system's rules would unlock without asking.
- Backups are encrypted with the key in use when they were written: after
  changing the password, old backups still open with the old one.

## Documentation

[Architecture](docs/architecture.md).

## License

BSD-3-Clause; see [LICENSE](LICENSE). The generator's word lists are under
CC BY 4.0; see [their license](src/vault/words/LICENSE).
