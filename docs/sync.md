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

The commands run without a shell, so use quotes for words with spaces. They
only see the encrypted file, and they're stored on this computer, not in the
database.
