# Architecture

How Passwords is built, and why. To learn how to use it see [Using
Passwords](usage.md), and for what it protects you from see
[Security](../SECURITY.md).

There's a single KDBX 4 file, and three ways to get to it that share one
session.

```mermaid
%%{init: {"flowchart": {"nodeSpacing": 20, "rankSpacing": 35, "padding": 8}}}%%
flowchart LR
    user[User] --> window[Window]
    browser[Browser] -- extension --> ask{{Ask for permission}}
    apps[Other apps] -- keyring --> ask
    window --> session[Session]
    ask --> session
    session <--> file[(KDBX file)]
    file <-- sync --> devices[Devices]

    classDef plain fill:#30363d,stroke:#768390,color:#e6edf3
    class user,browser,apps,window,ask,session,file,devices plain
```

Having the database open isn't enough to get a secret out of it. When a browser
or another app wants one, Passwords asks the user for permission first, and
remembers the answer if they want to. This is an additional layer of security,
since the encryption only protects the file while the database is locked.

There are two exceptions: an app can always read what it stored itself, and the
question for apps can be turned off in Settings.

All of that is one process, `cutefish-passwords`, with two helpers:

- **`cutefish-passwords-browser-host`** is what the browser starts. It passes
  the messages to the socket, and starts the application if it isn't running.
- **`cutefish-passwords-file-dialog`** opens the file dialogs. Nobody can
  inspect the memory of the application (`src/hardening.h`), and the desktop
  portal refuses callers like that. The helper never holds a secret.

## Concepts

- **Database**: the entries, groups and settings of the user. On disk it's an
  encrypted KDBX file, and it's only decrypted in memory, while it's unlocked.
- **Entry**: one item of the database, like a login, with its fields,
  attachments and previous versions. Entries live in groups.
- **Key**: what opens the file. It's derived from the password, the key file
  and the hardware key, whichever the user has set up.
- **Session**: the object that owns the open database, and the only one that
  unlocks, changes, saves and locks it. It isn't a login or browser session,
  there's one and it lives as long as the application.
- **Prompt**: a window that asks the user something for a browser or another
  app.
- **Pairing**: the permission a browser gets the first time it connects.
  Without it, it can't ask for anything.

## Principles

- The file belongs to the user. If another program stored something in it that
  we don't know about, it has to be there after we save.
- Never lose the file. Keep the previous version, and merge what changed
  somewhere else before writing.
- Don't implement cryptography. It comes from Botan, we only implement the
  container format.
- Keep secrets for as little time as possible. Nothing is decrypted while the
  database is locked.
- Ask before giving anything away.

## Layers

Each layer is a static library in `src/<layer>`, with its tests in
`tests/<layer>`. A layer can only use the ones above it in this table.

| Layer | What it does | Uses |
|---|---|---|
| `model` | The database in memory, only data | |
| `kdbx` | Turns bytes into a database and back | `model` |
| `vault` | Editing, search, merging, importing, saving, codes and the generator | `model`, `kdbx` |
| `hardware` | Hardware keys over USB | `model` |
| `app` | The session, sync, clipboard and settings | `vault`, `hardware` |
| `secrets` | The desktop keyring | `app` |
| `browser` | The protocol of the browser extension | `app` |
| `ui` | Views and windows | `app`, and the entry fields of `browser` |
| `filedialog` | The file dialog helper | |
| `shell` | Connects the views with everything else | `ui`, `secrets`, `browser`, and the protocol of `filedialog` |

`src/main.cpp` puts them together. Three rules keep this easy to test:

- Nothing below `app` knows about the event loop, and nothing below `ui` knows
  about views.
- Views are passive. They get data, draw it and emit signals.
- Library code never looks for the user's home. Paths, buses and devices are
  always handed in, so a test can't touch real data.

## Session

`app::Session` is always in one of these states:

| State | What's in memory | What can happen |
|---|---|---|
| `NoDatabase` | Nothing | Create a database or choose a file |
| `Locked` | Nothing decrypted, only the path of the file | Unlock it |
| `Unlocking` | The key, while it's derived and the file is decrypted | Wait, or cancel |
| `Unlocked` | The whole database and its key | Read, search, edit and save |

When a browser or an app asks for something and the session isn't `Unlocked`,
there's nothing to search in, so the user has to unlock it first. Locking wipes
the database and the key from memory. If a change wasn't saved yet, the last
save finishes in the background with its own copy and then wipes it.

- Deriving the key, encrypting and writing happen on a thread pool. Everything
  else that touches the database happens on the event loop's thread.
- It locks when the user asks, after some inactivity, when the screen locks and
  before sleep. The time asleep counts as inactivity too.
- **Unlocking with the system password** is off by default. When it's on,
  locking keeps the hashed parts of the key, encrypted with another key that
  lives in the kernel's keyring (`app::KeptKeyStore`), and polkit decides if
  the user can use them. They're forgotten if polkit refuses, when they expire,
  if the key changes, on quit, and before sleeping if the computer can
  hibernate. If the system authorizes without asking anyone the feature isn't
  available, since any program could open the database.

## File

### Saving

There's no save button. The user edits an entry, the session changes it in
memory, and half a second later it writes the whole database to the file.

At that moment the new change is only in memory, and another device could have
synced its own version to the disk. Just writing ours over it would lose those
changes, so the session remembers the hash of the file it last read or wrote,
and the storage (`vault/storage.h`) compares it before replacing anything:

```mermaid
%%{init: {"sequence": {"mirrorActors": false, "width": 120, "height": 40, "actorMargin": 60, "messageMargin": 28}, "themeVariables": {"actorLineColor": "#768390"}}}%%
sequenceDiagram
    participant Session
    participant Storage
    participant File as KDBX file

    Note over Session: Unlocked, with a new change
    Session->>+Storage: saveDatabase()
    Storage->>File: Compare with what we read
    opt Another device changed it
        Storage-->>Session: Changed
        Session->>File: readFile()
        File-->>Session: The other version
        Session->>Session: merge()
        Session->>Storage: saveDatabase()
    end
    Storage->>File: Replace, keep a backup
    Storage-->>-Session: Saved
```

After a merge, both the memory and the file have the changes of the two
devices. The database stays unlocked the whole time. If the file keeps changing
it tries five times, and then tells the user that it couldn't save.

- Every edit goes through `vault/editing.h`, that takes care of the timestamps,
  the history and the recycle bin.
- We write a new file first, check that it opens and then replace the old one
  (`vault/storage.h`). Some network folders don't allow that, so there we make
  a safety copy and write in place.
- The hardware key is needed for each save, because its challenge is the seed
  of the key derivation and every save uses a new one. If it isn't there the
  save waits, except for the last one before locking, that goes to a copy next
  to the file.
- New databases use Argon2id with 64 MiB. We don't use more because phones have
  to open the same file.
- What the model doesn't know is kept as XML and written back.

### Merging

`vault/merge.h` compares by UUID and modification time, and the version that
loses goes to the history of the entry. Two details:

- Other programs may rewrite every entry without changing its time, so we
  compare them in a canonical form (`vault/digest.h`).
- We record the custom data that was removed (`vault/removals.h`), otherwise an
  older copy would bring it back.

Importing isn't merging. Another database goes into its own group
(`vault/import.h`), because the same UUID only means the same entry in two
copies of the same database.

### Sync by commands

For copies that only a program can reach, `app::Syncer` runs a command to
download the other copy, merges it, and runs another one to upload the result
if there's something new on this side. If the download or the merge fails
nothing is uploaded.

The commands run without a shell and only see the encrypted file. They're
stored in the settings of this computer and not in the database, since another
device could change them there.

## Browsers

The protocol is the one from the KeePassXC-Browser extension. The extension
can't open the file, it sends messages and the application decides what to
answer.

This is what happens when the user clicks its icon in a login field. The
browser is already paired, and the session can be locked or unlocked:

```mermaid
%%{init: {"sequence": {"mirrorActors": false, "width": 120, "height": 40, "actorMargin": 60, "messageMargin": 28}, "themeVariables": {"actorLineColor": "#768390"}}}%%
sequenceDiagram
    participant User
    participant Browser
    participant Passwords

    User->>Browser: Click the icon
    Browser->>+Passwords: get-logins
    opt The database is locked
        Passwords->>User: Unlock prompt
        User-->>Passwords: Password
    end
    Note over Passwords: Unlocked, find the logins
    opt First time for this site
        Passwords->>User: Access prompt
        User-->>Passwords: Allow
    end
    Passwords-->>-Browser: Logins
    Browser-->>User: Fill in the form
```

The unlock prompt opens the database, and the request waits for it. The access
prompt is about one site: the entries match its address, but the user hasn't
allowed it to have them yet. The answer can be remembered in each entry. The
browser only gets the entries that were allowed, never the whole database.

- While it's locked the extension still sees the database as open
  (`ClientSession::handleVeiled`), so the user doesn't have to start again
  after unlocking. To check the pairing we only store the hash of the database
  and a digest of each pairing's key.
- Loading a page never asks for an unlock, only a click does. A new pairing has
  to wait until the database is unlocked.
- If the user dismisses a prompt the same question won't come back for a while.
- A sign-in without a passkey we can use is answered without asking, so that
  the browser can try its own. A page can use this to find out if the user has
  a passkey that it already knows about.
- Passkeys are sent as user-verified, because sites require it, but a click
  only proves that someone is there.

### Prompts

They show up above the other windows and take the focus, so they could get a
key that was meant for something else. That's why they ignore anything that
would accept them during the first 0.8 s, and pairing always needs a click. Any
text that comes from outside goes through `app::displayText` first.

## Keyring

Desktop apps keep their own secrets, like a token or the password of a mail
account, in the keyring. They ask for them over D-Bus with a standard called
Secret Service, whichever application is behind it.

`shell::Keyring` answers those requests with one group of the database, and
each entry in it is an item of the keyring. Each item has a list of the
programs that can use it (`secrets/access.h`), and the one that created it is
always there.

Here an app already found its item and needs the secret. In Secret Service each
item can be locked by itself, so `Unlock` means opening the database and also
getting permission for those items:

```mermaid
%%{init: {"sequence": {"mirrorActors": false, "width": 120, "height": 40, "actorMargin": 60, "messageMargin": 28}, "themeVariables": {"actorLineColor": "#768390"}}}%%
sequenceDiagram
    participant App
    participant Passwords
    participant User

    App->>+Passwords: Unlock(items)
    opt Database locked
        Passwords->>User: Unlock prompt
        User-->>Passwords: Password
    end
    Note over Passwords: Unlocked
    opt App not on the list
        Passwords->>User: Access prompt
        User-->>Passwords: Allow
    end
    Passwords-->>-App: Unlocked items
    App->>+Passwords: GetSecrets(items)
    Passwords-->>-App: Secrets
```

If the database is open and the app is on the list, the user doesn't see
anything. With "Always Allow" the app goes to the list, and with "Allow Once"
it can use the item for 30 seconds, enough for the `GetSecrets` that comes
next.

- Finding out the program (`secrets/program.h`) isn't always possible. For a
  shell or an interpreter we look for the program that started it, and if we
  still can't be sure it's asked every time and never remembered.
- Searching and reading labels never asks for permission, but if the database
  is locked a search has to wait for the unlock. Changing or deleting an item
  always needs permission.
- We only take the keyring's name if no other program has it.
- The browser never sees this group.

This keeps normal apps apart, but it can't stop malware running as the same
user. The question can be turned off in Settings.

## Not built yet

- An SSH agent that serves the keys stored in the database, and maybe a GPG
  agent.
- One place to see and revoke what was always allowed, for sites and for apps,
  with a record of when. The window only lists the apps of each item, and the
  sites remembered in an entry can't be seen or removed yet.
- Having more than one database open.
- Adding attachments and looking at the history of an entry. Both are kept in
  the file, but the window can only save the attachments.
- Moving a group from the window, the session can already do it.
- Showing the site in the unlock prompt. The extension doesn't send the address
  when it asks for an unlock.
- A limit for what the browser socket reads each time it wakes up, that needs a
  change in the toolkit.
- Hardware keys through a smart card daemon or NFC.

## Tests

There are logic tests, scenario tests that use a window, and layout tests.
Always run them through `ctest`: each one gets its own namespaces, a temporary
home and a private bus, and no test waits for real time to pass.
[AGENTS.md](../AGENTS.md) has the rules to add a new one.
