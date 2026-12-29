# Importing and exporting

[← Using Passwords](usage.md)

<img src="../screenshots/import-summary.png" alt="What will be imported, before anything changes" width="440">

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
