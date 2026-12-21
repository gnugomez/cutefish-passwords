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
- **Feels built in.** One instance, reachable from the application and
  the browsers; it locks with the screen and asks for the password where
  it is needed, as the system would.

## Layers

Each layer is a static library in `src/<layer>` with tests in
`tests/<layer>`. A layer uses only the layers above it in this table.

| Layer | Target | Uses | What it is |
|---|---|---|---|
| `model` | `passwords-model` | the standard library | The database in memory, plain data, headers only |
| `kdbx` | `passwords-kdbx` | model, Botan, Expat, zlib | Bytes to a database and back |
| `vault` | `passwords-vault` | model, kdbx, Botan | Rules over a database: one-time codes, password generation, search, editing, merging, and the file on disk |
| `hardware` | `passwords-hardware` | Botan, libusb (optional) | Hardware keys' HMAC-SHA1 challenge-response: listing keys and asking one, behind an interface a test fills with software keys |
| `app` | `passwords-app` | vault, hardware, toolkit base | The running session: lock state, background work, timers, clipboard, preferences, the D-Bus service |
| `secrets` | `passwords-secrets` | app, Botan, toolkit base | The desktop keyring's D-Bus API and the portal's secret backend over a group of the database, and the import from the keyring in use |
| `browser` | `passwords-browser` | app, Botan | The browser extension's protocol over the session, its socket server, and the native messaging host it starts |
| `ui` | `passwords-ui` | app, toolkit | Views and windows |
| `filedialog` | `passwords-filedialog` | toolkit base | The file dialog helper: its arguments and answer (`passwords-filedialog-protocol`, the standard library alone) and its portal call |
| `shell` | `passwords-shell` | ui, secrets, browser, filedialog's protocol | The running application: controllers between the views, the session, the keyring and the browser server |

`passwords-browser-fields` is a small part of `browser` that only needs
`model`: which fields hold further websites and passkeys. `ui` uses it to
show and hide them without depending on the protocol.

`src/main.cpp` wires them. Nothing below `app` knows the event loop, and
nothing below `ui` knows a view.

The top-level `CMakeLists.txt` finds every dependency once, adds the
layers as a plain list of subdirectories, and builds and installs the three
executables (`cutefish-passwords` in the binary directory, the browser
host and the file dialog helper in the libexec directory), the desktop
file and the D-Bus service
file (`org.cutefish.Passwords.service.in`, started with `--background`).
`tests/` is added with `BUILD_TESTING`; the vault benchmark only with
`-DPASSWORDS_BENCHMARKS=ON`. `PASSWORDS_HARDWARE_KEYS` (on) builds the
libusb backend. An old `-DPASSWORDS_COMPONENTS=…` is ignored with a note.

The application's first line makes it non-dumpable (`PR_SET_DUMPABLE` 0,
`hardening::refuseTracing()` in `src/hardening.h`): no other process of
the user may attach to it or read its memory through `/proc`, whatever
the system's ptrace policy (Yama's `ptrace_scope`), and the kernel neither
writes a core file of it nor pipes one to a crash collector. Only a
process with `CAP_SYS_PTRACE` (root) still can. Its `/proc` entries become
root's except the world-readable ones: `stat`, `status`, `cmdline` and
`cgroup` stay readable by anyone, the directory itself stays the user's,
and `exe`, `root`, `environ`, `maps`, `mem` and `fd` are refused to every
other process of the user. What reads them:

- The process itself (its start time and its own pidfds' `fdinfo` for the
  authorization subject and the callers it identifies, its executable for
  the toolkit, the kernel keyring of the kept key): unaffected, a process
  may always read its own entries.
- The system authorization service (Quick Unlock's subject): it turns the
  pidfd into a pid through its own `fdinfo`, reads the uid from `status`,
  the start time from `stat`, the session from `cgroup`, and `cmdline` for
  its log only; all of them world-readable.
- The desktop's application runtime (quit by pid) checks the owner of
  `/proc/<pid>` and reads `stat`; the dock reads `cmdline` and `stat`:
  readable. The compositor reads `exe` only of clients in its allowlists
  (clipboard managers, capture, system dialogs), status items and the
  computer control's agents, none of which this application is.
- The bus daemon takes the peer's credentials from the socket, not from
  `/proc`; the portal's secret backend is called by the portal, which
  identifies its own callers, not its backends.
- The desktop portal identifies every caller by opening `/proc/<pid>/root`
  and refuses one whose entries it cannot open. The application's file
  dialogs, its only portal use, therefore run in a helper (below). Opening
  links (the toolkit's application runtime, or a started handler) and
  showing a file (the file manager's bus service) do not use the portal.

A program the application starts (a sync command, the file dialog helper,
a link's handler) is dumpable again once it has called `exec`.

Each file dialog is one run of `cutefish-passwords-file-dialog`
(`src/filedialog/helper_main.cpp`, in the libexec directory beside the
browser host), started by `shell::HelperFileDialogs` with `posix_spawn`,
no shell, in a process group of its own, with standard input from
`/dev/null`, its output on a pipe, the error stream shared and every other
descriptor closed. Its path is compiled in (`PASSWORDS_FILE_DIALOG_PATH`)
and handed over by `main.cpp`; tests give a fake. The request travels in
its arguments (`filedialog/protocol.h`: the mode, title, accept label,
filters, the suggested name, a starting folder, the window handle and the
application's pid). Arguments are visible to other processes of the user,
and nothing in them is secret: a title, a file name like "Passwords
backup.kdbx" or an attachment's name, a folder. The helper calls the
portal's `FileChooser.OpenFile` or `SaveFile` on the session bus itself
(the toolkit's `ui::FileChooser` takes only a window of the calling
process, not another process's handle) and listens for the `Request`
object's `Response`. It writes the answer as NUL-terminated fields, the
kind (`chosen`, `cancelled`, `failed`) then each path or the error, and
exits; paths may hold any byte but NUL. The application reads the pipe on
its loop as it comes (at most 4 MiB, more ends the helper as broken),
collects the helper through a pidfd, and takes the output only from a
helper that exited with status 0; a failure is logged and answers as a
cancel. The dialog is parented to the window that asked for it: the
application exports the window through xdg-foreign
(`ui::Window::exportHandle`, "wayland:<handle>", the toolkit keeping the
export for the window's life) and passes the handle, so the portal shows
it over that window and modal to it. The helper ends on its answer, on
SIGTERM (closing the portal request first), and with the application:
it sets `PR_SET_PDEATHSIG` and then checks that its parent is still the
pid it was given. One dialog runs at a time; a new one, the database
locking (from unlocked), the window closing and quitting end the one in
progress (SIGTERM, then SIGKILL after two seconds), which then answers
nothing. A dialog costs one process start and a bus round trip, nothing
on the loop while it is open.

The browser host sets the core file limit to zero at its start
(`hardening::disableCoreDumps()`); the kernel then writes no core file
itself, but it ignores the limit when cores are piped to a collector
(`core(5)`), which decides for itself. It makes itself non-dumpable once
the application's first answer comes: until then the application must be
able to read its executable to name it in the pairing prompt, and the
host holds only the browser's first messages, a public key or sealed
ones.

Nothing is locked into memory by the application. Botan's `secure_vector`
draws from Botan's own locked pool while it has room, which covers the
kept key's sealed bytes (`app/kernel_keyring.cpp`) and Botan's working
buffers; the composite key (`kdbx::CompositeKey`, three 32-byte arrays)
and the decrypted database are ordinary memory, which swap may hold.

The build defaults to `RelWithDebInfo` when no build type is given, and
compiles this project's targets with the stack protector, stack clash
protection, control-flow protection, `_GLIBCXX_ASSERTIONS` and, in the
optimized configurations, `_FORTIFY_SOURCE=3`, and links them as
position-independent executables with full RELRO (`-z relro -z now`) and
no executable stack; each flag only where CMake's check finds the
compiler or linker takes it. The settings file is made 0600 at start,
before anything is written to it (`app::makePreferencesPrivate`), as it
holds the sync command lines; the toolkit's atomic write keeps the mode of
the file it replaces.

Library code never asks where the user's home is. Every path, the
preferences file included, is handed in by `main.cpp` (or, for the browser
host, `browser/host_main.cpp`), so a test passes a
temporary directory and cannot reach real data.

## kdbx

`kdbx/kdbx.h` is the whole interface. Reading is `readKdfParameters()`,
`deriveKey()` (slow by design) and `read()` with the transformed key;
writing is `write()` with the transformed key kept from reading, so a save
costs no key derivation.

New databases use Argon2id with 64 MiB and parallelism 2, the passes timed
once per process for about 0.75 s on the processor at hand, at least 8
(`KdfParameters::createCalibrated()`). The memory stops at
`kRecommendedMaxArgon2Memory` (64 MiB) because phones open the same file in
autofill extensions with little memory to spare; within that, memory is
what makes guessing on graphics processors costly. `kdfStrength()` calls
parameters above that figure Heavy and those below the
`kMinRecommended*` figures (8 MiB, 256 MiB of memory times passes, a
million AES-KDF rounds) Weak; the Security page says so in one line, and
Strengthen gives a weak database a new database's parameters with what
opens it now (`KeyChange::replacesKdf`); the timing runs in the change's
job on the thread pool, never on the event loop. Nothing else changes a
database's parameters.

The writer refuses what the reader would: XML nested deeper or with more
elements than the parser takes, a header above its limits, content above
the inflate limit, and (in `vault/storage.h`) a file above
`kMaxDatabaseFileSize`. Bytes after the last block are refused: they
cannot change what is read, as every block before is authenticated, but
they mean the file is not what was written.

A database that other devices also protect with a hardware key's
challenge-response looks exactly like one opened with the wrong password:
nothing in the file tells them apart.

`kdbx` knows nothing of devices. `CompositeKey::setChallengeResponse()`
takes the key's 20-byte answer and adds its SHA-256 after the password and
key file, as other programs do; the challenge is the KDF seed
(`hardwareChallenge()`), and `KdfParameters::withNewSeed()` gives the one a
save writes.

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
  database's own custom data converges item by item on its timestamp, and
  entries' custom data with the entry. A removal is kept as a record of its
  own (`vault/removals.h`: the item `org.cutefish.Passwords.RemovedCustomData`,
  one `<time> <key>` line per removed key, dropped after 400 days), so an
  older copy that still has the item does not bring it back; adding the
  key again later wins. Other programs carry the record as any other item.
  A new value alone is no change, as some programs rewrite an item on every
  save; an item added or removed is. Group custom data is merged with the
  group, newest wins. A merge is refused, leaving the local database as it
  was, when the other copy has a null UUID or one UUID twice, when the
  local one does (unlocking gives each later duplicate a new UUID, saved as
  an edit, so this does not last), or when the root is an entry on either
  side (`MergeReport::refused`). Edits are stamped `max(now, previous + 1)`,
  so a copy whose clock ran ahead does not win over a later edit here.
  A group whose placements would form a cycle goes to the root,
  moved one second after its newest placement, so merging again keeps it
  there.
- `vault/storage.h`: reads the file, and saves it by writing a temporary
  file in the same directory, syncing it, keeping the previous version as a
  backup and renaming over the original. The backup goes beside the file,
  or into a backup directory outside the synced folder when one is given
  (`SessionEnvironment::backupDirectory`, or the folder chosen in Settings),
  as many as asked for (`<backup>`, `.1`, `.2`…, oldest dropped first).
  The temporary file is `.~<name>.<random>.tmp`, a name sync clients skip;
  ones a crash left are tidied at unlock (`cleanStaleTemporaryFiles()`:
  removed when they repeat the file, otherwise moved to the backups).
  Where the folder refuses a new file or the rename (some network and FUSE
  mounts), or when Settings asks for it, the file is written in place
  instead: a safety copy first, then write, truncate, fsync, read back and
  decrypt. On failure the previous bytes are written back and read back to
  check; when that fails too the safety copy is kept beside the file as
  `<name>.previous-<UTC time>.kdbx` (mode 0600; the backup, or a new copy,
  when it cannot be), and the save fails with `StorageError::NotRestored`
  and that path, which the message shows. A symbolic link is followed and
  kept either way. Conflict copies always go beside the file, named
  `<name>.unmerged-<time>.kdbx`.

### Synced folders

- The watcher follows the database's directory, so a file replaced by a
  rename or written in place is seen when its writer closes it; the same
  folder is watched for conflict copies, which are offered as they appear.
- A file that changed and reads as cut short or not a database yet is
  another program's write in progress: it is read again after 1, 2, 4, 8
  and 16 seconds, and a save that meets it waits the same way, keeping the
  edits, before either counts as a failure.
- Saves are conditional on the bytes last read: a change in between is
  read, merged and saved again. Nothing is written when nothing changed.
- Reloading on outside changes and saving after every change are not
  settings: turning either off would only let two versions drift apart.

### Sync by commands

For a remote copy reached only through a program, such as a cloud drive's
command-line client, Database Settings has a Sync section. The database
stays a file on this computer; a sync (`app::Syncer`, in `app/sync.cpp`)
downloads the other copy, merges it in, and uploads the result.

- **Commands.** Two lines kept in the preferences under the database's
  path, never in the file: a download command and an upload command, each
  with `{file}`, for example
  `transfer-tool copy remote:Passwords.kdbx {file}`. A line is split into
  words as a shell would (single and double quotes, backslashes) but runs
  with no shell: the first word is looked up on the PATH, there is no
  expansion, stdin is `/dev/null`, and output and errors are captured
  together, the last 12 lines kept. A line without `{file}`, with an open
  quote, a trailing backslash or several lines is refused, and stays in
  its field with the reason. Each command has a time limit (30 s by
  default); past it, or when the database locks, its whole process group
  gets SIGTERM, then SIGKILL two seconds later. Running is behind
  `app::CommandRunner`; `app::systemCommandRunner()` uses `posix_spawnp`
  with a new process group and the signal mask the process blocked
  cleared.
- **Download.** `{file}` is a file named as the database in a new folder
  made with `mkdtemp` in a 0700 directory: under the runtime directory, so
  it is gone at logout even after a crash, or beside the settings file
  for `--config`. That directory must be a real directory (not a link)
  owned by the user; one open to others is made 0700, and the run stops
  when it cannot be. A folder rather than a ready file, because transfer
  tools may skip or refuse a destination that already exists. The folder
  is removed with what is in it after every run. A failed command, a
  missing or empty file stops the run: nothing is merged or uploaded.
- **Merge.** `Session::mergeCopy` reads the copy with the database's
  keys, the current and the previous one, deriving again for a new seed
  and asking the hardware key as reloads do, then merges it in with
  `vault::merge`. A copy that does not open, a hardware key that is not
  there, a copy whose root group has another UUID (another database with
  the same password), or a merge refused (above) stops the run: nothing is
  merged or uploaded. A merge that changed something is saved through
  the usual save, and the run waits for it; a save that fails (including
  one waiting for the hardware key) stops the run.
- **Upload rule.** The file is uploaded only when this side has something
  the other copy lacks, which is when any of these holds:
  1. there is no record of a sync that got through, or the SHA-256 of the
     file before the download differs from the one recorded then: the
     file changed here since;
  2. merging the database into the copy (`vault::merge(copy, database)`)
     would change the copy: it lacks an entry, an edit, a move or a
     deletion;
  3. an edit was made after the merge and saved during the run.
  Otherwise nothing is uploaded: what the other copy brought is already
  saved here. After a run that got through, the time and the SHA-256 of
  the file are recorded for the database's path.
- **Upload.** `{file}` is a private snapshot of the database file, read
  until it matches the file's state before and after and written 0600 into
  a new folder like the download's, so a save during the upload cannot
  tear what goes up. A lock lets a running upload finish (or reach its time
  limit), as it carries only the encrypted file; quitting stops it.
- **Upload This Database** runs only the upload command, after a
  confirmation that it replaces the other copy, for a first sync when
  there is none yet. Automatic syncs never upload without a download that
  got through.
- **When.** Sync Now runs at once. With Sync Automatically on, a sync
  starts 2 s after an unlock and 5 s after the last of a run of saves that
  no sync made: each save restarts that wait, and the save a sync makes
  starts nothing. One runs at a time; a sync asked for meanwhile makes one
  more follow it. Locking stops a run at once, but for an upload under
  way. Nothing new runs while locked.
- **Failures.** The section's status shows the last error with the
  command's last lines. A manual run says how it went in a toast; an
  automatic one shows a toast only for the first failure after a run that
  got through, then stays quiet until one gets through again. With Sync
  Automatically on, a run that failed for want of the hardware key is
  tried again when a key is plugged in.

The commands are the user's own, run as the user: they get the database
file, encrypted as it is on disk, and nothing else; no password or key
reaches them. They are trusted as a line typed in a terminal would be,
which is why they live in this computer's settings and never in the
database, where another device's copy could change them. The remote copy
can change between the download and the upload; the next sync merges
what that upload overwrote only if another device still has it, as with
any copy-based sync. Hashing the file runs on the thread pool, during
syncs only: unlocking and saving cost nothing more.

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
  saves; the key is then derived again, off the event loop. For such a
  copy (the file rewritten, a conflict copy, a sync download) the file's
  parameters, unauthenticated until derived, may ask at most 4 times the
  open database's Argon2 memory and 8 times its work, and never more than
  1 GiB, 32 GiB of memory times passes or 2^28 AES-KDF rounds
  (`work::copyKdfAllowed`); a copy beyond that is not read
  (`UnlockError::HeavierCopy`, `SaveFailure::heavierCopy`, the signal
  `heavierCopyRefused`), and the messages say to lock and unlock. A
  database then unlocked by hand, which keeps the reader's limits, reads
  copies until the next lock with those limits alone
  (`work::CopyLimit::ReaderOnly`), so the heavier file, conflict copy or
  download is merged and the save or sync goes on; the merged result is
  written with the open database's own parameters.
- **Kept copy.** When writing in place fails and the previous version of
  the file could not be put back, the save names where it is kept
  (`SaveFailure::keptCopy`). The session keeps that path
  (`Session::keptCopy`) through later failures, until a save succeeds,
  another database is opened or created, or the user dismisses it
  (`dismissKeptCopy`); the window shows it beside each save failure, with
  Show in Files, which dismisses it.
- **Lock** drops the database and the key. It happens on request, after
  inactivity, and when the session locks or the machine goes to sleep.
  For sleep, `app::BusSystemEvents` holds a delay inhibitor lock from the
  login manager (`Inhibit("sleep", …, "delay")`), releases it once
  `PrepareForSleep(true)`'s handlers have locked, and takes it again on
  `PrepareForSleep(false)`, so the database is locked before the machine
  sleeps (within the manager's `InhibitDelayMaxUSec`). The loop's timers
  stand still while the machine sleeps, so the inactivity lock, the kept
  key's end and the clipboard's clearing keep their deadline on the clock
  that counts sleep (`CLOCK_BOOTTIME`) and are checked again on resume.
- **Change of key** (`Session::changeKey`) gives the database a new
  password, key file, or both, keeping its hardware key. It runs as the
  hardware key's change does: a `Credentials` job builds the new composite
  key from the one in use (the key file read, the hardware key asked to
  answer the new seed), derives it, and the change is saved at once
  through the usual save. It is kept only once that save is on disk: a
  failed save, a key that does not answer, or a lock before the save puts
  the key from before back, and the caller is told why. A lock while the
  new key's save is writing cannot stop that save landing: the lock's last
  save then writes the database under the key from before, and the caller
  is told only once that save is over. `KeyChangeResult::previousKeyHolds`
  says whether the file is known to open as before; when it is not (that
  last save failed, or a restore did), the Database Settings window keeps a
  key file it made for the change and names it, rather than deleting what
  the file may need. While the database has a password, every change
  carries it (`KeyChange::currentPassword`, and the argument of
  `changeHardwareKey`), and the session checks it itself against the
  SHA-256 the composite key keeps of it, in constant time
  (`Session::checkPassword`): a change without it, or with another, is
  told `KeyChangeResult::wrongPassword` at once and changes nothing. A
  database without a password asks for nothing: what opens it then is a
  key file or a hardware key, which a person at the session cannot type
  again, so there is nothing to check. The session keeps no password, and
  the change wipes the ones it carries when it goes. A change that would
  leave nothing to open the database with is refused. A change other than
  Strengthen keeps the key derivation's parameters with a new seed and
  times nothing.

### Hardware keys

`hardware::HardwareKeys` lists keys and asks one for its HMAC-SHA1
answer, off the event loop. The system implementation speaks the keys'
OTP frames (`hardware/otp_protocol.h`) over libusb control transfers on
interface 0, so it needs no daemon: the device node is the seat user's
when the key's smart card interface is on, as it is out of the box. A
build without libusb gets `UnsupportedKeys`, and nothing offers a key.
Nothing is ever written to a key.

The session never keeps an answer. Because the seed is the challenge and
every save takes a new seed, as other programs do, a save first runs a
`Prepare` job (new seed, ask the key, derive) and only then takes its
snapshot, so edits made while a touch is awaited go into the same save.
The key asked is the one that unlocked, by serial, trusted while no key
has come or gone since its answer opened the file or made the keys
(`Keys::verified`). After any key comes or goes, the key, even one with the
same serial, must first answer the current seed so that it derives the
keys in use again; another key with the same secret (a backup) is accepted
the same way, and any other key is refused before anything is written.
That check costs one more answer (a touch, for a key that needs one) and
one key derivation, once per change of keys plugged in. A
key that needs no touch is asked twice and the answers compared. Without
the key a save fails with the edits kept and `KeyWait::Save`; the
`/dev/bus/usb` directories are watched (creation and removal only, then
a second's settling) and the save retried when a key comes. A change on
disk under a new seed waits the same way (`KeyWait::Changes`). The last
save at lock never waits for a touch: it goes to a copy beside the file
under the seed it already has. Preferences keep only the serial and slot
per database.

`app::CopyMerger` finds the copies beside the database that may hold edits
it lacks (the unmerged copies a save writes, and the conflict files of sync
services), and on the user's word merges them, reading each off the event
loop with the keys in use; once the database is saved with what they held
they move to the backup directory. Nothing is deleted, and a copy that
does not open stays where it is.

`app::ClipboardGuard` copies a secret, marks it as one for clipboard
managers, and clears it after a time if the clipboard still holds it,
also on resume when the time passed asleep. Text the user copies out of
the editor's password, one-time password's secret or a protected field
goes through it too: those fields (`ui::SecretField`) turn off the
toolkit's own copy, cut, menu and primary selection, hand Control+C,
Control+X and their menu's Copy and Cut to the guard while the value
shows, and copy nothing while it is masked. Pasting into them works, a
middle click's excepted. A protected value in the details shows only
after Show in its menu; hovering it reveals nothing.
`app::Preferences` is the settings file; keys it no longer knows are
ignored, so an older file still loads. `app::Service` owns
`org.cutefish.Passwords` on the session bus: a second launch calls it and
exits. The bus starts the application for that name with `--background`,
which opens no window; open, lock and quit called on it then do what
they say, open showing the window. Any program of the same user may call
them, as it could send the process a signal; none carries a secret, and
open only shows the window: with a kept key the window waits for Unlock…
or Return and asks the system nothing by itself.

### Unlocking with the system password

Off by default (`Security/quickUnlock`). With it on, `Session::lock` keeps
the parts of the composite key, the SHA-256 of the password and of the
key file (`kdbx::CompositeKey::parts`, 65 bytes: a flag byte and two
hashes), never the password typed and never a hardware key's answer, and
the hardware key's serial and slot. Nothing is kept while it is off, and
the first unlock after a start is always a real one: the time counts from
the last unlock with the password, key file or hardware key.

`app::KeptKeyStore` holds the parts. The real store (`kernelKeyringStore`,
`app/kernel_keyring.cpp`) seals them with ChaCha20-Poly1305 from Botan
under a fresh random 32-byte key each time, and puts that key in the
kernel's keyring of this process (`add_key` of a `user` key on
`KEY_SPEC_PROCESS_KEYRING`, permissions narrowed to the possessor) through
the raw system calls, no library. The sealed bytes stay in the process.
The key is invalidated, and the sealed bytes wiped, on every way out: once
the unlock with the parts has succeeded (reading them leaves them kept, so
a hardware key that is missing at that moment does not cost the kept key),
on expiry, when the switch goes off, a denial, a new password or key file,
another database opened or created, a key changed by another program, a
sleep that may write memory to disk, when the system's rules turn out to
ask nobody, quit, and the session's destruction. The
process keyring goes with the process. Without a process keyring the
feature is unavailable and nothing falls back to plain memory.

Unlock then asks `app::SystemAuthorizer`. The real one
(`app/bus_authorizer.cpp`) calls `CheckAuthorization` of
`org.freedesktop.PolicyKit1.Authority` on the system bus for the action
`org.cutefish.passwords.unlock` (installed with the application: the
active user enters their own password, never retained; inactive and
remote sessions are refused). The subject is this process (`unix-process` with a
pidfd, the pid and its start time), interaction is allowed, and the call
gives up after five minutes, cancelling with `CancelCheckAuthorization`.

The same call without the interaction flag (flags 0, no cancellation ID)
tells whether anyone would be asked; it never raises a dialog. It is made
when the switch is turned on (also at start) and again right before each
question. If the rules authorize without asking anyone, as a rule that
answers yes to an administrators' group does, a kept key would open the
database at any program's call: nothing is kept then, a kept key is
forgotten, the question is not asked (the unlock view says why), and
Settings disables the switch with "This system's rules would unlock
without asking for your password." A rule that asks again is seen at the
next check, and the next unlock with the password keeps the key again.
Authorized: the parts unlock through the usual job, the hardware key
asked again for the current seed. Refused: the key is forgotten and the
password form shows. Dismissed: nothing changes. No service, no agent
(a challenge the agent cannot answer) or no answer in time: the password
form for this attempt, the key kept. A file whose key changed elsewhere
fails with `WrongKey`, which forgets the key and says so
(`keptKeyOutdated`). The authorization service's presence is watched, so
Settings follows it.

The expiry (`Security/quickUnlockMinutes`: 1 hour, 4 hours, 1 day, the
default, 1 week, or 0 for until quit) uses `CLOCK_BOOTTIME`
(`app::bootClock`), which counts sleep, through a session timer that
re-checks that clock when it fires and on resume, when a key whose time
passed asleep is forgotten at once; an expired key is also refused when
read.

A hibernation image holds the kernel's memory, the keyring key with it,
and the process's, the sealed bytes with it. The login manager's
`PrepareForSleep(true)` does not say which sleep comes (its `SleepOperation`
property, from version 256, lists candidates, not the operation under
way), and a suspend that hibernates later sends it once, at the suspend.
So at every `PrepareForSleep(true)` the kept key is forgotten unless this
system cannot hibernate at all: the kernel offers no `disk` state in
`/sys/power/state` (no support, or locked down), or no swap area other
than compressed memory (`zram`) is active in `/proc/swaps`, the only
places an image can go (`app::hibernationPossible`). A resume device
configured at boot is not required, since the login manager may set one
just before it hibernates. There is no switch for it: where the system can
hibernate, a plain suspend also costs the kept key.

What it gives away: a locked database opens for anyone who knows the
system password and sits at the session, and its key stays in the
process. Without it a locked database holds no key, so a reader of the
process's memory must wait for the next unlock; with it, root (the
process is not dumpable, so no other program of the user may trace it),
or a cold-boot or DMA attacker can at any time while it is locked take
the sealed bytes and run `KEYCTL_READ` inside the process. That gives the SHA-256 of the password and of the key file:
enough to open this file and every backup until the password changes,
and an unsalted fast hash to guess the password from. The keyring only
keeps the key out of core files,
swap and stray memory reads (not out of a hibernation image, see above),
and ties it to this process's lifetime. Settings' description of the
switch says this in one line. The hardware key is asked again
because its answer is what the file's key needs: keeping it would make
the key the only factor.

Locking costs, with the feature on, one serialization of 65 bytes, a
random key and nonce, one AEAD seal and a few system calls (microseconds);
the unlock costs the authorization's round trip and the same key
derivation as any unlock. Off, nothing is added.

### Lifetime

There is no menu bar item. One rule: the application keeps running while
a background service is on, Browser Integration or the Keyring, and
otherwise ends with its last window, after the last save. Without a window
it answers the browsers and the apps, and starting it again shows the
window through the single-instance handoff. Started in the background with
both off it opens nothing and quits after a short grace unless something
asked for a window meanwhile. Started in the background with the Keyring
on, it serves and claims the keyring's name before anything slow, so that
the bus call that started it is answered.

## ui

One window, three columns: categories and groups, the entries of the
selection filtered by the search field, and the selected entry. With
nothing selected the entry's column shows a key glyph, No Item Selected
and a line on how to pick or add one. The edge between the list and the
entry drags (a double click puts back the default width); the list grows
as far as leaves the entry 320 px and, in a narrowing window, gives way
before the entry does. Its width is kept on release, apart for the normal
and the compact list (`Appearance/listWidth`,
`Appearance/compactListWidth`; the sidebar's in `Interface/columnWidths`).

Compact List (Settings > General > Appearance, `Appearance/compactList`,
off by default) makes the list a table of 28 px rows, as the file
manager's list view: Title, User Name, Website and Date Edited, the
columns after Title shown from the left as the width has room for them,
under a header fixed while the rows scroll, every other row tinted by its
index. A click on a column's title sorts by it, again the other way round;
it is the same order as Sort By's (`Interface/sortOrder`), which the
controller keeps. A row's host and date are made when it is bound, so
scrolling formats only the rows coming into sight; switching rebinds only
the rows in sight and keeps the selection in sight. In Security the User
Name column shows the recommendation, under that title.

The Groups heading shows also without groups, with a New Group button at
its end; a right click on the sidebar's empty space, on All or on the
heading offers New Group too. Each makes a group at the top level and
selects it. No view moves a group yet, though the session can.

A locked database shows the unlock view in place of the columns: the
application's icon with a lock badge, Passwords Is Locked, a line naming
the database (its path as the line's tooltip), the password and Unlock.
More Options reveals the key file, the hardware key and opening another
database in place; they show without it while a key file or hardware key
is remembered for the database, while the hardware key waits for a touch,
and after a failed unlock. With a kept key
(see [Unlocking with the system password](#unlocking-with-the-system-password))
the view offers only Unlock… and Use Password Instead, which brings the
form back and withdraws a question being asked. The system is asked only
on Unlock… or Return in the focused window, never because the window was
opened or raised: `org.cutefish.Passwords`'s open is any program's to
call.

Views are passive: they are given data, draw it, and raise signals. The
window connects them to the session. This keeps each view testable without
a database file.

The sidebar's category tiles keep 4.5:1 for their text and their glyphs
against the theme's colors, whatever shows through the window: the light
tile is opaque, a badge's glyph is white, and a selected tile takes the
badge's colour darkened only as far as its white text needs
(`ui::selectedFill`).

### Settings

There are two Settings windows, each a window of its own beside the main
one, both a `ui::SettingsWindow` given its kind and laid out as the
desktop's Settings app: a translucent sidebar of sections, each with a
coloured badge, and the section's page beside it under a header with its
title.

- **Settings**, the application's, works locked or unlocked. General
  shows the database file (name, path, size, last save; opening another or
  making a new one), locking, the clipboard, Appearance (Compact List),
  and a row that opens the
  database's settings, disabled with the reason while it is locked.
  Locking holds Unlock with System Password and how long its key is kept,
  disabled with the reason when the keyring or the authorization service
  is missing or when the system's rules would ask nobody; its description
  says the key stays in memory while locked. Files
  (how saves are written, backups, what synced folders do), Browsers (the
  switch, its status and one row per browser found) and Keyring follow,
  the last two only where available.
- **Database Settings** (Control+Shift+comma, and beside Settings in the
  application menu and the header menu) is offered only while the
  database is unlocked, and closes with its dialogs when it locks. Its
  title and the caption over its sections name the database. General
  edits the name saved in the file and shows what the file is (location,
  size, last save, format, cipher, key derivation, contents). Security
  changes the password (`ui::ChangePasswordDialog`: the current password,
  the new one twice, its strength, and the problem in place of the
  strength), adds, replaces or removes the key file (an existing one, or a
  new XML 2.0 key file of 32 random bytes from the system's generator,
  never written over another file), the hardware key, and strengthens the
  key derivation. Every one of these asks first for the password the
  database opens with now (`ui::CurrentPasswordDialog`, one field; the
  password dialog has its own), before any file chooser or key list, and a
  wrong one stays in the dialog with the problem under the field; a
  database without a password asks nothing. The key file and hardware key
  then ask again, saying that a lost key file or key locks the database
  for good.
  Sync holds the two sync commands, Sync Automatically, the time limit,
  the last sync's status with any error and output, Sync Now and Upload
  This Database (see [Sync by commands](#sync-by-commands)). Browsers lists
  the browsers paired with the database, each removable, and Import &
  Export follows.

The Keyring's report and hand-over steps are pages of its own, with a back
button in the header; Escape goes back, then closes. Each window's last
section is remembered in the preferences.

Every page is a `ui::SettingsPage` over its window's `ui::SettingsContext`:
the `PreferencesData` shown, and the signals the pages raise. The pages are
passive; `shell::SettingsController` fills the data from the preferences,
the session, the browser integration and the keyring, writes each change
to the preferences at once, and runs what needs a dialog (the password,
the key file and the hardware key, in `shell/databasesettings.cpp`, and
the sync commands, in `shell/syncsettings.cpp`;
removing a browser's pairing; the file choosers). After a new password,
key file or hardware key is saved it offers, once, to delete the backups
that still open the old way, and it remembers the key file's path for the
unlock form.

### Import and Save a Copy

Import (File > Import Passwords…, or Database Settings > Import & Export)
reads a CSV export or another KDBX database into the open one, in three
steps that change nothing until the last:

1. `vault/csv.h` reads RFC 4180 CSV as exports write it (byte order mark,
   CRLF, quoted multi-line fields, comma, semicolon or tab), refusing text
   that isn't UTF-8 or a quote left open, with the line. `vault/import.h`
   maps a known header's columns by name (title, URL or Url, user name,
   password, notes, OTPAuth or "OTPAuth URL", and common others); for any
   other header the dialog asks what each column holds, with a preview
   whose passwords are masked. Another database is read off the loop with
   its own password, key file and hardware key (`Session::readDatabase`).
2. `vault::planImport()` sorts the items into additions and duplicates
   (same host, without scheme, `www.`, port or path, or the title when
   there is no address, and the same user name, folded; the recycle bin
   doesn't count), and lists the rows that can't be imported and the
   one-time passwords that aren't keys. The summary shows all of it, the
   target group (a new group named after the file by default) and what to
   do with duplicates: skip, update the password (the old one goes to the
   history), or keep both.
3. Import applies the plan as one edit (`Session::importEntries`), so the
   next save writes it with its backup like any change. One-time passwords
   go through `vault::setTotp`; one that isn't a key is kept, protected, in
   a field of its own and named in the summary. After a CSV file, moving it
   to the trash (`shell/trash.h`, the freedesktop.org layout) is offered,
   never done unasked.

Another database is imported into a group, not merged: its entries keep
their UUIDs, history, attachments, custom fields, icons and times, under
copies of its groups, and get a new UUID only when theirs is taken. A sync
merge (`vault/merge.h`) would instead fold its root into ours and treat
same-UUID entries as one, which is right for two copies of one database
but would scatter an unrelated one's groups across ours and let its older
entries lose to ours silently.

Passkeys can't be exported to CSV, which the summary says. There is no
export to CSV, a plaintext file of every password: Save a Copy writes a
KDBX copy encrypted as the database is (`Session::saveCopy`), never over
an existing file.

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

The browser starts `cutefish-passwords-browser-host`, which relays its
messages to the socket. When nothing listens there, the host asks the bus
to start `org.cutefish.Passwords` (`StartServiceByName`), keeps what the
browser sends meanwhile, and waits up to five seconds for the socket; if the
application cannot be started or never listens, it ends with an error and
the browser reports the application as unavailable. A host given
`--socket` starts nothing. Started this way with no database configured,
the application answers that no database is open, and asks nothing.

The server never releases a secret or changes the database on its own.
`shell::BrowserPrompter` asks the user in a prompt per question (pairing,
access to a site's logins, saving a login, a new group, saving or using a
passkey), and `shell::UnlockPrompt` asks for the password when a browser
needs the locked database. All are `ui::PromptDialog`: a new toplevel
without a title bar, so it cannot be dragged, centered on the screen and
kept above other windows, because the compositor focuses a window as it
maps and gives no other way to take the focus from the browser. Its body
is the menus' translucent glass with the compositor's blur behind the
rounded card only; nothing in it moves while it waits. It shows the
application's icon and the question; the site questions show the site's
registrable domain large with the full host under it and the name the
asking browser was paired under, the passkey questions the relying party's
ID with the page's host under it, and the pairing question the database's
name and the program that asks (below).

Because a prompt takes the focus as it maps, keys and clicks meant for
another window land in it. Every `BrowserPrompter` question therefore
ignores everything that would confirm it for `PromptDialog::kInputGuard`
(800 ms) from when its window shows, measured by a timer on the loop's
monotonic clock; its confirming button is disabled until then, and nothing
has the focus that Space could press. Escape, Cancel and a close by the
compositor answer no at any time, so a prompt is never left without an
answer. After the guard Return confirms, except for pairing: the pairing
question is confirmed only by a click on Connect, or Space once the user
moved the focus to it, and the name field's Return does nothing. No login
is ticked in "Allow Access", even when it is the only one: allowing takes
a click on it. A question the browser withdraws closes its window. The
keyring's access card has the same guard, its Always Allow disabled with
the confirming button, and so has the unlock card's Unlock… form for a
kept key, which has no field to type into; the unlock prompt with the
password field needs the password typed and has no guard.

Every string a prompt shows that comes from a browser, a page or the
database (titles, user names, passkey user names, group names, the
pairing's name, hosts and relying party IDs) goes through
`app::displayText`: one line, control characters and line separators as
spaces, bidirectional controls removed, invalid UTF-8 replaced, at most
120 characters with an ellipsis. Stored values are left as they are, except
the pairing's name, which is cleaned the same way before it is stored. The
keyring's prompts use the same function, with their own lengths.

The pairing question names who asks. As a connection comes the server
reads the peer process from `SO_PEERCRED`, holds it with a pidfd
(`SO_PEERPIDFD`, else `pidfd_open`), and reads its executable in `/proc`,
checking after the read that the descriptor still holds that process, as
the keyring's caller identification does (`browser/peer_process.h`). The parent's
executable name (its command name when that is hidden) is read the same
way. When the executable is the host path the manifests name, the prompt
says "Through the browser relay, started by" the parent, which is the
browser; otherwise it names the program and its path, and says in the
warning color that it is not the browser relay installed with Passwords.
This is information, not verification: any process of the user can run
the relay with input of its own, and the prompt never says the browser
was verified. Reading it costs a few small `/proc` reads per connection,
on the loop; they never block. Which process a pidfd still holds is read
from its `/proc/self/fdinfo` (`app::pidOfDescriptor`), shared with the
keyring's caller identification.

### While locked

A locked database the integration knows stays open to the extension, and
the first request that needs its contents unlocks it: one step for the
user, where the extension would otherwise show its locked state and a
Reopen button to press before trying again.

The integration knows a database when it was unlocked with the
integration on, in this run or an earlier one: its database hash and,
per pairing, the name and a SHA-256 of the identity key
(`browser::KnownDatabase`, worked out on every unlock and change of the
database). It is kept in `<state directory>/browser-pairings.json`
(`~/.local/state/cutefish-passwords`, or the directory of a settings file
given with `--config`), mode 0600, with the database's path, written only
when it changes, removed when the integration is turned off or no pairing
is left, and replaced after an unlock that finds another database or
other pairings. It holds nothing derived from an entry. Kept outside the
encrypted file it tells a reader which database is paired, as the
extension's own storage does, and lets anyone who can reach the socket
pass the hash test; the pairing test needs the identity key itself, which
the file keeps only as a digest. Nothing is released, saved or paired
before a real unlock and the pairing's check against the database itself,
so the file cannot be used to pair.

While the database is locked and known (`ClientSession::handleVeiled`):

- `get-databasehash` answers the known hash and `test-associate` checks
  the pairing against the digests, at once: the extension times both out
  after half a second on its status, Reopen and `updateDatabase` paths,
  and then takes itself as disconnected.
- `generate-password` is answered, `lock-database` answers that it is
  locked, `get-totp` is refused (nothing was released since the lock).
- `associate` is answered that the database is not open, at once, and
  asks for nothing: not the pairing, not the unlock. Otherwise any process
  of the user could have the pairing question follow straight on the
  user's own unlock. The extension shows the database as closed; Connect
  works once it is unlocked.
- Every other request needs the pairing proved by `test-associate`
  against the digests (`ClientSession::isVeilAssociated`) before anything
  else is done for it, an unlock asked for included.
- `get-logins`, `set-login`, `get-database-groups`, `create-new-group`
  and the passkey requests wait for the unlock, which the extension allows:
  it sends them without a timeout (`sendMessage` without `enableTimeout`
  in `background/client.js`). Every one but `get-logins` is taken as coming
  from the user (a save from the banner, a passkey ceremony of the page)
  and asks for the unlock itself; nothing can check that, only that the
  client is paired. A `get-logins` asks only after a gesture: the
  extension's page load (`kpxc.retrieveCredentials` from
  `initCredentialFields`) sends `get-databasehash` without
  `triggerUnlock`, while the in-field icon, a fill from the menu or a
  shortcut, the banner and the popup go through
  `receiveCredentialsIfNecessary` or a forced retrieval, which set it
  (`page.retrieveCredentials`'s third argument). `triggerUnlock` is outside
  the sealed message, so a `get-databasehash` with it asks for the unlock
  only from a client whose pairing was proved; from one that has not tested
  it yet (as after a key exchange or the lock) the unlock is asked once its
  next `test-associate` passes, and never when it fails. A `get-logins`
  with no unlock asked for is answered that there are none, and asks
  nothing. Passkeys with `mediation: 'conditional'` never reach the
  application.
- The unlock is the one `shell::UnlockPrompt` asks for everyone: the
  card naming the browser with Unlock…, which asks the system's
  authentication with a kept key (see
  [Unlocking with the system password](#unlocking-with-the-system-password)),
  otherwise the password prompt, also after a refusal or once the kept key
  expired. An app of the keyring asking at the same time shares it.
- Unlocked, the waiting requests go on as if sent then, through the
  site's access question and the other prompts as usual. A connection
  whose requests were answered gets no `database-unlocked`: the extension
  took the database as open all along, and the signal would make it clear
  the credentials it just filled (`keepass.updateDatabase`,
  `page.clearAllLogins`). Every other connection gets it, and its visible
  tabs ask for their logins again (`kpxc.detectDatabaseChange`). Requests
  of one client wait in order, and only one question per client shows at a
  time, so a second login request answers with what the site is already
  allowed.
- Dismissed, every waiting request is answered as the user declining:
  no logins found (error 15), which the extension shows as no logins and
  not as a closed database, a canceled passkey (error 22 in the response),
  on which the page falls back to the browser's own passkeys (the
  extension's `passkeysFallback`, on by default), and canceled or denied
  for the others. A request waits at most `promptTimeout` (two minutes),
  and a client keeps at most eight.
- Unlocked into another database than the hash told (the file replaced
  while locked), the waiting requests fail their pairing and the
  connection gets `database-unlocked`, on which the extension sees the new
  hash and tests its pairing again.

Locking still pushes `database-locked`: the extension then clears the
credentials it holds for every tab, tests the association again, finds the
database open and asks for the visible tabs' logins, which page loads
answer with none. A request whose question was open when the database
locked is answered that the database is not open.

When nothing is known (the integration was off at the last unlock,
another database was chosen, or the application started without ever
having unlocked this one with the integration on), every request on the
locked database is answered at once that the database is not open, and
nothing is opened or answered from memory. The extension then shows the
database as locked: a request that carries `triggerUnlock` (Reopen, the
in-field icon, a fill from the menu or a shortcut) shows one unlock
prompt, unless the main window is in front, where the unlock form already
is. With no pairing to check, any client can ask for it here, as any
process of the user can open the window and its unlock through
`org.cutefish.Passwords`; nothing is released by it. Further requests while it is open change nothing. A wrong password
stays in the prompt with the error under it; a key file remembered for the
database is used with the password. On unlock the server pushes
`database-unlocked` to every browser, on which the extension tests the
association again and the page carries on to its logins, asking the
site's access as usual. Canceling answers nothing more and does not ask
again until the next gesture. Locking withdraws every waiting question.

A page cannot bring a dismissed question back in a loop: after the user
dismisses the unlock prompt or the system's question, or turns down,
abandons or lets a pairing be withdrawn, nothing asks the same again for
10 seconds for every browser, and for a minute for every connection of the
program that asked, by its user and executable, so that connecting again
does not get round it (`ClientPolicy`'s `quietAfterDismiss` and
`connectionQuietAfterDismiss`; the server keeps a program's quiet times
while one of its connections is open or they run). Meanwhile a request that would unlock is
answered as declined, or, when nothing is known, that the database is not
open, and a pairing is refused as canceled. Unlocking or locking ends the
unlock's quiet time.

What it costs: on every unlock and change of the database, a pass over
the database's custom data and one SHA-256 per pairing, compared with
what is known, and a write of a few hundred bytes when that changed;
nothing at lock. Per request while locked, one SHA-256 for a pairing test.

`lock-database` is answered only for a paired client: an unpaired process
that reaches the socket cannot lock the database. `get-databasehash` is
not: the extension asks for it before it pairs and before it tests a
pairing, and takes an error as a closed database.

### What the socket shares

The socket is shared by every process of the user: at most 16 connections
and 4 questions waiting at once. One process gets at most 4 of the
connections (`ServerOptions::maxConnectionsPerProcess`) and its clients at
most 2 of the questions (`ClientPolicy::maxPendingPromptsPerPeer`), so one
process cannot take them all; many processes still can. The toolkit's
socket reads everything that is there on each wake-up, which the
application cannot cap without changing the toolkit; a message is still
cut off at 1 MiB and a connection that sends one is dropped.

A pairing is a bearer key. The extension proves a pairing by sending the
identity key `associate` stored (`test-associate` compares it, nothing
more), and sends it to whoever answers the socket. A process of the user
that removes the socket from the user's runtime directory and listens in
its place collects the key from the next relay that connects, and can then
use it as that browser: get the logins of every site with a remembered
Allow for any pairing (remembered choices are per entry and site, shared
by all pairings) and ask the rest through the prompts. Nothing in the
protocol prevents it; the relay does not check who listens.

### Passkeys

The authenticator data of every registration and assertion carries
user present and user verified. The prompt's click is a test of presence,
not a verification of the user; the database being unlocked is the only
authentication behind it, and it may have been long before. The flag is
kept all the same: relying parties that ask for `userVerification:
"required"` refuse a credential or an assertion without it, and the
reference implementation of the protocol sets it on every request. A
relying party therefore takes a click for a second factor.

`crossOrigin` in the client data is always false, which is true of every
request that reaches the application: the extension's page script refuses
a call from a frame that is not same-origin with its ancestors and sends
no frame information.

A credential the page excludes (`excludeCredentials`) that the database
holds is told to the page only after the user has seen a question for that
site ("Passkey Already Saved") and answered it, as WebAuthn asks of an
authenticator; nothing is saved either way. "No usable passkey" for a
sign-in is still answered at once: the extension falls back to the
browser's own passkeys on any error, so a question there would come
before every sign-in with a passkey kept elsewhere. A page can therefore
still learn whether the database holds a passkey for its site whose
credential ID it names.

## Keyring

With the Keyring setting on, `shell::Keyring` serves the desktop keyring
(`org.freedesktop.secrets`, the Secret Service API) from one group of the
database, `Keyring`: an item is an entry, its attributes the entry's plain
fields, its secret the password, or an attachment when it is not text.
`secrets::Server` publishes its objects first and then asks for the name,
never replacing an owner and never queueing behind one. While another
program has the name, the setting says which (its executable's name, from
the bus), the application watches the name and takes it as soon as it is
free, and the Hand Over page shows the steps. Nothing is stopped by the
application itself.

The keyring serves whichever database is open, and the file chooses the
group: the group named by the file's `FDO_SECRETS_EXPOSED_GROUP` setting
when there is one (so that another program serving the same file serves
the same group), else the group `Keyring` directly under the root. A file
someone else made or shares can so name any of its groups, and every
program on the bus then reads that group's titles, user names, URLs and
notes. The root, the recycle bin and anything in it are never served,
whatever the setting says. The collection's label is the group's name:
any client may read it, none may set it (a set answers InvalidArgs, as an
item's refused setters do).

The browser never sees that group. While the Keyring setting is on and a
group is chosen, the shell gives the browser integration its UUID
(`Keyring::servedGroup`, through `BrowserIntegration::excludedGroup`), and
`browser::Visibility` leaves out every entry in it, at any depth: no login
or passkey is offered from it, a save never goes into it (not as the
default group, not by UUID, not by a group path the extension asks to
create), and the group list the extension reads leaves it out. With the
setting off nothing is left out, since nothing serves the group then.

On, it also writes
`<data directory>/dbus-1/services/org.freedesktop.secrets.service`, which
starts the installed application with `--background` for the name, and
asks the bus to read its configuration again; the session bus reads the
user's data directory before the system's, so this file wins over another
keyring's. Off, it removes the file if it is ours (a file another program
wrote is left alone and shown). The file is ours when its first line is
the one the application writes, or its `Exec` names this executable's
exact path; a link at its place is never ours. It is written through a
new file of a random name, created exclusively and never through a link,
then renamed into place. Another settings file given with
`--config` is another instance: it serves while it runs and writes no
file.

The same name serves the portal's secret backend
(`org.freedesktop.impl.portal.Secret` at `/org/freedesktop/portal/desktop`),
so the portal configuration that named the previous keyring's backend for
that name keeps working unchanged. A sandboxed app's secret is an item with
its `app_id` attribute, 64 random bytes made on first use and handed out
only once saved; one imported from the previous keyring is handed out as
it is. A dismissed unlock or a request the portal closes is answered
canceled. The secret is written to the descriptor the app passed through
the portal (the specification says only that it is writable), never
waiting on it: a socket with a non-blocking send, a pipe through a
non-blocking description of our own, anything else with the descriptor
made non-blocking for the write. A full pipe or socket, or a reader that
went, fails that request (2) and nothing else; the application ignores
`SIGPIPE` for good measure. A regular file ignores the non-blocking flag;
a sandboxed app cannot normally mount a file system that would hang.

Only the desktop portal may ask for an app's secret: `RetrieveSecret` is
answered only when its sender is the current owner of
`org.freedesktop.portal.Desktop`, which the server watches (asynchronously,
the owner cached and updated as it changes; a call that comes before the
first answer waits for it). Any other sender gets AccessDenied, with no
card and no item made. So a program on the bus cannot claim an app id, and
`app` programs in the access lists come only from the portal.

A locked database is asked for once for all waiting apps:
`shell::KeyringPrompter` shows the unlock prompt the browsers use
(`shell::UnlockPrompt`, one `ui::PromptDialog`) naming the app that asked
(its executable's name, or the sandboxed app's id), with the hardware key's
states and a wrong password in the prompt. Cancel, a close by the
compositor, a withdrawn request and quitting answer locked. When every
program waiting for it has disconnected (or the portal closed its
request), the prompt is taken down with no quiet time after it; an
unlock in
the main window answers everyone waiting. While the main window is in
front no prompt opens: the unlock form is there, a toast says which app
waits, and the app waits for the unlock (so does a browser's request for a
known database; for one nothing is known of, it is answered at once). Quitting answers every waiting app
and releases the name before the last save.

With a kept key `shell::UnlockPrompt` shows the same card, naming the
browser or the app that asks, with Unlock… in place of the password field,
for the browsers and the apps alike; the system's dialog, which cannot say
who asked (a custom message needs root), is raised only by that click.
Cancel on the card, or dismissing the system's dialog, is a dismissed
prompt (the browsers' and the keyring's quiet time after it apply); a
refusal, or a system that cannot ask, opens the usual password prompt. A
question the main window already asks, at the user's click there, serves
without a card.

### Which app may use an item

With "Ask Before an App Uses Another App's Secret" on (the default), each
item has a list of the programs that may use it without asking
(`secrets/access.h`), and the program that created it is put on it.
Searching and reading an item's label and attributes are never asked
about; reading its secret, changing it, deleting it, and replacing it
through CreateItem are. A program not on the list gets one card
(`shell::KeyringPrompter`, the same `ui::PromptDialog`): "<app> wants to
use “<item>”", its path and what it ran through in small lines, and Deny,
Allow Once and Always Allow. Always Allow writes the program into the
list for what was asked: from a card about reading, reading only, and a
later change or deletion asks again; from a card about changing or
deleting, reading, changing and deleting. The card says which, and says
that this keeps apps apart and cannot stop harmful software. Allow Once
covers that call and the same connection for 30 seconds, for what was
asked (a change allows reading too);
Deny fails the call and keeps the card away for that program and item for
a minute. Nothing is ever denied for good without a card. A batch
(GetSecrets, or a search that unlocks several items) is one card listing
the items. Cards come one at a time, after the unlock card, and the same
program's requests join the card already queued. At most four cards wait
for one program, and eight for all unknown programs together (each of
their connections is a program of its own); a request past that fails at
once, as a denial does.

What a client stores is bounded: a secret of 1 MiB, a label of 64 KiB,
64 attributes per call, names of 1 KiB and values of 64 KiB. A client may
not write the password, one-time-code fields, protected fields, passkey
fields or the access list through attributes. It may write `URL` and
`UserName`, which the other programs that serve the same file map to the
same fields; such entries stay in the served group, which marks them as
the keyring's.

Each item's entry shows its list under "Apps with Access", every program
with its path and a remove button, and "Read only" beside a program that
may read the item but not change or delete it.

How the bus waits: a client that searches first, as the reference library
does, finds the items it may not use in the "locked" list (Item.Locked is
answered per caller); Unlock returns a Prompt, and its Prompt() shows the
card, which may stay up as long as the user likes. A direct GetSecret,
GetSecrets, SetSecret, Delete or CreateItem waits up to 20 seconds, below
the bus's 25-second default; after that GetSecret answers IsLocked, a change
answers AccessDenied and GetSecrets leaves the item out, while the card
stays and its answer counts for the next call. Setting Label or Attributes
cannot wait (a property's setter has no reply to hold) and is refused for a
program not on the list.

Who the program is (`secrets/program.h`): the executable of the process
that owns the bus connection, pinned by the bus's process descriptor. It
is found off the event loop (`secrets::CallerIdentifier`, at most two
threads of its own at a time), because it reads files the process names
(its executable's path, its script, its sandbox's information file), and
a file system that does not answer would otherwise freeze the
application; a caller not found within 5 seconds is unknown for that
connection. The threads are not joined, so one stuck for good does not
keep the application from quitting. For
a shell, an interpreter or a launcher that only runs another program (a
short list of file names in `secrets/compat.h`, and `/etc/shells`), it is
the first ancestor that is none of these, each parent pinned in turn and
the parent link checked again after pinning; the helper is kept beside it,
so "mail client through the command-line client" and the command-line
client run by something else are different programs. An interpreter
whose first argument is a script file is that script; an interpreter
given any other option first is unknown, as an option can make it run
other code. A runtime that runs whichever app started it (a language
runtime, an application shell, a compatibility layer, the sandbox's own
helpers; the list is in `secrets/compat.h`) is unknown. A chain that ends
at an interactive shell is "<helper> (run from <terminal>)"; one that
ends at the service manager is "<helper> (run by <unit>)" when it was
started as a service of its own. The unit is read from the process's
control group, which the user's own processes choose, so it is shown and
never remembered: such a program is asked each time. A parent that went
away, a process that was moved to another parent, or anything unreadable
makes the program unknown: it is always asked, never remembered, and
never put on the list of an item it creates.

An executable is only taken when it is the file its path names here: the
process must be in the application's mount namespace, and the device and
inode of its executable must be those of the file at that path (a program
replaced by an update keeps its path). Otherwise it is unknown.

A process in a sandbox (the sandbox's information file in the root of
the process, read through `/proc/<pid>/root`, or a sandbox's control
group) is that sandbox's app: the app id the file names, shown as
"<app id> (unverified)" and remembered as such, never as any other app.
The bus proxy a sandboxed app talks through has the same file, so an app
that calls the Secret Service directly is its own app, not the proxy.
Without an app id it is unknown. The id is the sandbox's word: any
program that can make a user namespace can write such a file of its own,
which is why it is shown as unverified and never counts as the portal's
app. The portal's per-app secret belongs to the app the portal names,
from the start.

The program is found at the connection's first call and checked again,
from `/proc` alone, at each call that decides something: a process that
started another program since (its executable changed) or exited is an
unknown program for the rest of the connection. What stays possible: a
process that connects, hands the connection to a child and then starts an
allowed program before the first call is that program, as the bus names
the connection's owner and not the code that uses it; so is a process that
starts the same executable again with other arguments.

The list is kept in the entry's custom data under
`org.cutefish.Passwords.KeyringAccess`: a version line, then one program
per line (`exe`, `script`, `terminal`, `app` or `sandbox`, a tab, the
path or id, and a tab and the helper when there is one), sorted; a
program that may only read has the helper's field even when empty, then
a tab and `read`. A line without it allows reading, changing and
deleting, as every line written before did; a reader that does not know
the `read` form leaves the line out, so it allows less, never more. A
`service` line written before is read as nothing. Changing it
saves the database but makes no history item. Programs are named by path,
so an update installed at the same path stays allowed, and a different
program put at that path is allowed too. When two copies of the database
are merged the newer list wins (no union), so a program taken off the list
on one device stays off. Items imported from another keyring start with an
empty list: each program asks once, when it first uses one, and Always
Allow settles it. The entry's detail lists the programs under "Apps with
Access", each with a button that takes it off.

What this protects and what it does not: it keeps ordinary apps from
reading each other's secrets without the user noticing. It cannot stop
harmful software that runs as the same user: such a program can read the
memory of Passwords or of the program it imitates, put its own executable
at an allowed path, run an allowed program with its own arguments, hand
its connection to an allowed program as above, or write a sandbox's
information file of its own. It names programs, not what they do with a
secret once they have it.

Sessions' keys (the encrypted transfer's) are scrubbed when the session is
closed, when its client disconnects and when the provider stops.

"Import from the Current Keyring…" copies every item of the keyring that
has the name now into the group, before taking over, keeping each item's
created and modified times; running it again copies only what changed.
It shows its progress, can be canceled, and reports what was imported,
updated, already there and not imported, with the reasons. The previous
keyring keeps its own items, so going back loses nothing.

The Hand Over page, shown while another program has the name, gives the
commands that stop it for good when the user's service manager runs it
(read from the manager over the bus: the unit and what triggers it), the
commands that bring it back, and the lines of the login configuration that
start a keyring at login. These are only shown, never run.

## Not built yet

- More than one open database: Settings speaks of "the database" so that
  General can become a list.
- Naming the site in the unlock prompt: the extension's unlock request
  carries no address.
- Passkeys while locked: the extension does not ask to unlock for them, and
  the page falls back to its other sign-in.
- Unlocking with a fingerprint: the system's authorization already asks
  for one where the agent offers it.
- Hardware keys over a smart card reader daemon or NFC.

## Tests

Three kinds, as in the other applications: logic tests with no toolkit
user interface, scenario tests that drive a window through the toolkit's
test driver, and layout tests. Run them only through `ctest`.

`tests/CMakeLists.txt` registers every binary with `passwords_add_test`
and a kind (`logic`, `scenario`, `layout`, `benchmark`); scenario and layout
binaries share a resource lock, so pure logic tests live in binaries of
their own. Every test runs through `CMAKE_TEST_LAUNCHER`: the toolkit's
`isolate.py` (vendored in `tests/common/`) gives it new user, mount and PID
namespaces with a fresh `/tmp`, runtime directory and home over the real
one, records any write under `.config`, `.local` or `.cache`, and starts a
private bus with `dbus-run-session` and `tests/common/dbus-session.conf`.
A binary that uses the bus is marked `BUS`: its `main()` (in
`tests/common/main.cpp`) refuses to run unless the session bus is a
private one that owns no keyring or desktop name, and a
`<binary>-refuses-another-bus` test checks that it does. Scratch
directories come from `tests/common/scratch_dir.h`, which aborts when it
cannot make one.

The file dialog helper is tested three ways: its protocol alone; its portal
call and the helper binary against a fake portal on the private bus,
including a parent that is not dumpable; and the application's side over a
fake helper (`tests/shell/fake_file_dialog.cpp`) whose request's title
picks its behavior. `passwords-app-binary-tests` starts the application
with `--help` into a full pipe and checks from outside that it is not
dumpable before it has opened anything.

Timers and clocks are injected: the secrets server, the browser server and
the session take a timer factory, so tests fire quiet times, waits and
grace periods with fake timers instead of waiting.
