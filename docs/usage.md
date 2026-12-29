# Using Passwords

Passwords works with one database at a time. If you start it again you get the
window that was already open.

The generator, sorting and New Password are above the list. Edit, the search
field and Lock are above the selected item. Settings, Database Settings and
importing are in the menu bar.

Closing the window quits the application, once everything is saved. With the
browser integration or the keyring turned on it keeps running without a window,
to answer them.

## Settings

- **Settings** (Control+comma) is about the application: which database it
  opens, locking, the clipboard, the look of the list, how files are saved,
  browsers and the keyring.
- **Database Settings** (Control+Shift+comma) is about the database, so you
  need to unlock it first: its name, password, key file and hardware key, the
  paired browsers, sync, importing and saving a copy.

### Changing how the database opens

You can change the password, add, replace or remove a key file, and add or
remove a hardware key. If the database has a password you'll be asked for it
first. The change is only kept if the save works, otherwise the database still
opens as before. If Passwords can't be sure, for example because the database
locked in the middle of the change, it tells you and keeps the new key file.

Keep a copy of your key file somewhere else than the database. Without it you
can't open the database anymore.

New databases use Argon2id with 64 MiB, adjusted to take around three quarters
of a second on your computer. The Security page tells you if a database uses
something weaker, and Strengthen fixes it. It also tells you if the settings
are too heavy for some phones.

## 🔒 Locking

The database locks after some time without activity, when the screen locks and
before the computer sleeps. The time asleep counts too. Copied passwords are
removed from the clipboard after 30 seconds, unless you change it.

### Unlock with System Password

With this option, in Settings > General > Locking, you type your database
password once and then unlock it with the password you log in with. If the
database uses a hardware key you'll still need it.

You choose how long this lasts, from an hour to a week or until you quit. You
will need the database password again before that if:

- the system password is refused
- you change the password or the key file, or open another database
- you turn the option off
- the computer sleeps and can hibernate, since that would write the key to the
  disk

It needs polkit, with its agent running, and the kernel's keyring. It isn't
available if your system authorizes without asking for a password, and the
option tells you so.

It makes locking weaker, so read [Security](../SECURITY.md) before you turn it
on.

### Hardware keys

Keys with HMAC-SHA1 challenge-response in slot 1 or 2 work directly over USB,
you don't need any daemon. Your user needs access to the device, which the
system's rules normally give you if the smart card interface of the key is
enabled. Passwords never writes to the key.

## 🔄 Saving and syncing

Changes are saved by themselves, and the previous version is kept as a backup.
If another program or device changed the file in the meantime both versions get
merged. If your sync tool left conflict copies next to the database, Passwords
offers to merge them too.

If your copy is in a place that only a command can reach, like the client of a
cloud drive, go to Database Settings > Sync and set a download and an upload
command, with `{file}` where the path goes. Passwords downloads the other copy,
merges it and uploads the result if there's something new on this side. If the
download fails nothing is uploaded.

## 🎲 Generator

<img src="../screenshots/generator-words.png" alt="The generator's options for words" width="360"> <img src="../screenshots/generator-characters.png" alt="The generator's options for characters" width="360">

You can open it from the window, from File > Password Generator, or next to the
password while you edit an item. It remembers the options you used.

- **Words** picks from three to ten random words out of a list of long, short
  or distinct ones, with the separator and the casing you want. Also Add puts
  characters of other kinds inside a word, Hackerify swaps letters for digits,
  and Add Salt adds four random characters.
- **Characters** lets you choose the length, the kinds of characters and the
  ones to leave out. Characters that look the same, such as `0` and `O`, are
  avoided unless you allow them.

The strength only counts what is random. Swapping letters for digits is easy to
guess, so it doesn't add any.

## 🌐 Browsers

1. Turn on Settings > Browsers > Browser Integration, and then the browsers you
   want to use.
2. Install the KeePassXC-Browser extension in the browser and connect it.
3. Passwords shows which program is asking, and warns you if it isn't the one
   it installed. If it's right, click Connect.

The first time a site needs a login you'll be asked if you want to allow it.
Prompts ignore the keyboard and the mouse for a moment when they show up, so
you don't accept one by accident while typing.

If the database is locked, click the extension's icon in the field: you'll get
a prompt to unlock it, and then the login. To connect a new browser you need to
unlock the database first.

## Keyring

Turn on Settings > Keyring to let other programs store their secrets in the
database, in the `Keyring` group or the one that the database already uses for
that. It also works for sandboxed apps, through the desktop portal.

Only one program can be the keyring. If there's another one running, the
setting tells you which one it is and how to stop it. "Import from the Current
Keyring…" copies its items first, and leaves the originals where they are.

An app can use the secrets it stored itself. When it wants one that another app
stored Passwords asks you, and you can deny it, allow it once or allow it
always. You can turn this off in the same page. If the database is locked, the
first app that needs something shows a prompt to unlock it.

The browser extension never gets anything from the keyring's group.

## Importing and exporting

File > Import Passwords… takes two kinds of files:

- A CSV export with a header row. The usual columns (Title, URL, Username,
  Password, Notes, OTPAuth) are recognized by their name, and for the rest you
  choose what each column is.
- Another KDBX 4 database. The history, the attachments, the custom fields and
  the times are kept.

Before anything changes you see how many items are new, how many you already
have and which ones can't be imported and why. Everything goes to a new group
unless you choose another one.

A CSV file has all your passwords in plain text, so when it's done Passwords
offers to move it to the trash. Passkeys can't be exported to CSV, you'll need
to add them again on each site.

You can't export to CSV. Database Settings > Import & Export > Save a Copy
writes another KDBX file that opens with the same password and keys.

## Files

| What | Where |
|---|---|
| Settings | `~/.config/cutefish/passwords.conf` |
| Backups | `~/.local/state/cutefish-passwords/backups`, or the folder you choose in Settings |
| Browser socket | `$XDG_RUNTIME_DIR/cutefish-passwords/browser.socket` |
| Keyring activation | `~/.local/share/dbus-1/services/org.freedesktop.secrets.service`, while the keyring is on |
| Unmerged copies | `<database>.unmerged-<time>.kdbx`, next to the database |

The settings file never has a password or a key in it, and only your user can
read it.

If you want a second instance, `cutefish-passwords --config FILE` runs one with
its own settings, browser socket and backups.

## Compatibility

Passwords reads and writes KDBX 4.0 and 4.1, with AES-256, ChaCha20 or Twofish,
and Argon2d, Argon2id or AES-KDF. Key files can be XML 1.0 or 2.0, 32 bytes, 64
hexadecimal digits or any other file.

KDBX 3 isn't supported. If your database is that old, open it in another
program and save it as KDBX 4 first. Whatever other programs store in the file
is kept, even if Passwords doesn't show it.
