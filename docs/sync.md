# Sync

[← Using Passwords](usage.md)

The database is a single file, so you can sync it with whatever you use for the
rest of your files, and open it on your phone with any app that reads KDBX 4.

Changes are saved by themselves, and the previous version is kept as a backup.
If another program or device changed the file in the meantime both versions get
merged. If your sync tool left conflict copies next to the database, Passwords
offers to merge them too.

## Sync with commands

<img src="../screenshots/database-sync.png" alt="The Sync page of Database Settings, with both commands" width="640">

In case your copy is in a place that only a command can reach, like the client
of a cloud drive, go to Database Settings > Sync and set two commands:

- **Download** writes the other copy to `{file}`
- **Upload** reads your database from `{file}`

Passwords downloads the other copy, merges it and uploads the result if there's
something new on this side. If the download fails nothing is uploaded.

The first time, when there's no other copy yet, use "Upload This Database".
After that click Sync, or turn on "Sync Automatically" to do it after unlocking
and a few seconds after each change.

The commands run without a shell, so use quotes for words with spaces, and full
paths instead of `~`. They can't ask you anything either, so make sure they
work without a password first. They only see the encrypted file, and they're
stored on this computer, not in the database.

## Some ways to set it up

### A folder that's already synced

If you use Syncthing, Nextcloud or something similar, keep the database in one
of its folders. You don't need any command.

> [!NOTE]
> Make sure that the folder keeps the files on your computer. If it's a remote
> drive that's only mounted, like with `rclone mount`, you can only open your
> passwords when you have internet. In that case it's better to keep the
> database in a normal folder and use the commands below.

### A cloud drive, with rclone

[rclone](https://rclone.org) works with most of them, like Google Drive,
Dropbox, OneDrive or anything with WebDAV. Run `rclone config` once to add
yours, here it's called `drive`, and then use:

- **Download**: `rclone copyto drive:Passwords.kdbx {file}`
- **Upload**: `rclone copyto {file} drive:Passwords.kdbx`

It has to be `copyto` and not `copy`, since `copy` takes the destination as a
folder.

### Your own server, with SSH

You need a key that works without typing its passphrase each time, for example
one that's in your SSH agent:

- **Download**: `scp -B user@server:Passwords.kdbx {file}`
- **Upload**: `scp -B {file} user@server:Passwords.kdbx`

### A network folder or a USB drive

The database stays on your computer, so you can still open it when the other
place isn't connected:

- **Download**: `cp /mnt/nas/Passwords.kdbx {file}`
- **Upload**: `cp {file} /mnt/nas/Passwords.kdbx`
