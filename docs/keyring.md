# Keyring

[← Using Passwords](usage.md)

Desktop apps keep secrets in the keyring, like a token or the password of your
mail. Passwords can be that keyring, so they end up in your database.

## Turn it on

<img src="../screenshots/settings-keyring.png" alt="The Keyring page of Settings" width="640">

Turn on "Store Secrets for Other Apps" in Settings > Keyring. The secrets go to
the `Keyring` group, or the one that the database already uses for that. It
also works for sandboxed apps, through the desktop portal.

Only one program can be the keyring. If there's another one running, the page
tells you which one it is and how to stop it. "Import from the Current Keyring"
copies its items first, and leaves the originals where they are.

## Allow an app

<img src="../screenshots/prompt-app.png" alt="The prompt to allow an app to use a secret" width="340">

An app can use the secrets it stored itself. When it wants one that another app
stored, Passwords asks you:

- **Allow Once** lets it use the secret this time.
- **Always Allow** remembers it, so it won't ask again.
- **Deny** refuses it.

You can turn this off in the same page, with "Ask Before an App Uses Another
App's Secret". If the database is locked, the first app that needs something
shows a prompt to unlock it.

## See and remove access

<img src="../screenshots/apps-with-access.png" alt="An item with the list of apps that can use it" width="720">

Each item shows the apps that can use it under "Apps with Access". Click the
red button to remove one, and it will have to ask again.

Browsers never get anything from the keyring's group.
