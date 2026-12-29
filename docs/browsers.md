# Browsers

[← Using Passwords](usage.md)

Passwords fills in logins and passkeys using the KeePassXC-Browser extension.

## Set it up

<img src="../screenshots/settings-browsers.png" alt="The Browsers page of Settings" width="640">

1. Turn on Settings > Browsers > Browser Integration, and then the browsers you
   want to use.
2. Install the KeePassXC-Browser extension in the browser and connect it.
3. Passwords shows which program is asking, and warns you if it isn't the one
   it installed. If it's right, give the browser a name and click Connect.

<img src="../screenshots/prompt-connect.png" alt="The prompt to connect a browser" width="340">

To connect a new browser you need to unlock the database first. The browsers
you connected are in Database Settings > Browsers, where you can remove them.

## Allow a site

<img src="../screenshots/prompt-site.png" alt="The prompt to allow a site to use two logins" width="340">

The first time a site needs a login you choose which ones it can have. With
"Remember for this site" it won't ask you again for those, and for now that
can't be undone from the app.

Prompts ignore the keyboard and the mouse for a moment when they show up, so
you don't accept one by accident while typing.

## When it's locked

<img src="../screenshots/prompt-unlock.png" alt="The prompt to unlock the database for a browser" width="340">

Click the extension's icon in the field: you'll get a prompt to unlock the
database, and then the login. Loading a page never asks you to unlock it.
