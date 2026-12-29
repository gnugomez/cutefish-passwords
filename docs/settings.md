# Settings

[← Using Passwords](usage.md)

There are two windows, both in the menu bar: **Settings** (Control+comma) is
about the application, and **Database Settings** (Control+Shift+comma) is about
the database, so you need to unlock it first.

## General

<img src="../screenshots/settings-general.png" alt="The General page of Settings" width="640">

Shows the database that is open, and lets you open another one or create a new
one. Locking is here too.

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

### Clipboard and compact list

<img src="../screenshots/settings-appearance.png" alt="The clipboard and appearance options" width="640">

At the end of the same page you choose when copied passwords are cleared, and
turn on the [compact list](usage.md#compact-list).

## Files

<img src="../screenshots/settings-files.png" alt="The Files page of Settings" width="640">

- **Method**: "Replace the File Safely" writes a new file and checks it before
  it takes the place of the old one. "Write Directly to the File" is for
  folders that don't allow that.
- **Backups**: how many previous versions to keep, and where. If you choose a
  folder that is synced, the backups go to your other devices too.

## Database security

<img src="../screenshots/database-security.png" alt="The Security page of Database Settings, with a key file and a hardware key" width="640">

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

### Hardware keys

Keys with HMAC-SHA1 challenge-response in slot 1 or 2 work directly over USB,
you don't need any daemon. Your user needs access to the device, which the
system's rules normally give you if the smart card interface of the key is
enabled. Passwords never writes to the key.

Add one in Database Settings > Security > Hardware Key. It's needed to open the
database and also to save changes, so keep a second key with the same secret as
a backup.

## More settings

- [Browsers](browsers.md)
- [Keyring](keyring.md)
- [Sync](sync.md)
- [Importing and exporting](import.md)
