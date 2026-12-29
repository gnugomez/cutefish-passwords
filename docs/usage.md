# Using Passwords

- [⚙️ &nbsp;Settings](settings.md): locking, backups, key files and hardware
  keys
- [🌐 &nbsp;Browsers](browsers.md): fill in logins and passkeys
- [🗝️ &nbsp;Keyring](keyring.md): store the secrets of your apps
- [🔄 &nbsp;Sync](sync.md): use the same database on several devices
- [📥 &nbsp;Importing and exporting](import.md): come from another password
  manager

## Window

Passwords works with one database at a time. If you start it again you get the
window that was already open.

The generator, sorting and New Password are above the list. Edit, the search
field and Lock are above the selected item. Settings, Database Settings and
importing are in the menu bar.

Closing the window quits the application, once everything is saved. With the
browser integration or the keyring turned on it keeps running without a window,
to answer them.

## Compact list

<img src="../screenshots/compact-list.png" alt="The compact list, with columns for the user name, the website and the date" width="920">

If you have a lot of items, turn on Settings > General > Compact List. The list
becomes a table with smaller rows. Click a column to sort by it, and make the
list wider to see more columns.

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
