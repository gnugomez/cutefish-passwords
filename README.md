<div align="center">

<img src="appicon/256.png" alt="Passwords icon" width="128">

# Passwords

A simple password manager for Cutefish Desktop, that keeps your passwords in an
encrypted file you own.

**[Download](#installation)** ·
[User guide](docs/usage.md) ·
[Architecture](docs/architecture.md) ·
[Changelog](CHANGELOG.md)

</div>

<img src="screenshots/passwords.png" alt="Passwords" width="920">

There's no account and no server. It's a standard KDBX 4 file, so you can sync
it however you like and open it on your phone or any other computer with the
app you prefer.

## Features

- 🔑 **Logins, codes and passkeys** - All together, with groups, tags, favorites
  and search
- 🎲 **Generator** - Random passwords, or passphrases if you have to type them
- 🩺 **Security view** - Finds weak and reused passwords, offline
- 🔒 **Unlock it your way** - A password, a key file, a hardware key or a mix of
  them, and optionally your system password after the first time
- 💤 **Locks itself** - When you're away, when the screen locks and before
  sleep. Copied passwords are cleared too
- 🔄 **Made to be synced** - Changes from other devices are merged instead of
  overwritten, and the previous version is kept as a backup
- 🌐 **Browser integration** - Fills in logins and passkeys, using the
  KeePassXC-Browser extension
- 🗝️ **Desktop keyring** - Stores the secrets of your apps, using the Secret
  Service API
- 🛡️ **Asks before giving anything away** - Even with the database open, a site
  needs your permission to get a login, and so does an app that wants what
  another one stored
- 📥 **Import** - From a CSV export or another KDBX database

> [!NOTE]
> The browser integration, the keyring and unlocking with the system password
> are off by default, you can turn them on in Settings.

<img src="screenshots/security.png" alt="The security view, in the dark theme" width="920">

## Installation

### Debian 13

Passwords needs the
[Cutefish APT repository](https://github.com/cutefishos/packaging#apt-repository),
which you already have if you installed Cutefish from it. Download the package
for your computer from the
[latest release](https://github.com/gnugomez/cutefish-passwords/releases/latest)
and install it:

```sh
sudo apt install ./cutefish-passwords_*.deb
```

There's also a [nightly](https://github.com/gnugomez/cutefish-passwords/releases/tag/nightly)
with the latest changes. In both cases you need to download new versions
yourself, `apt` won't find them.

### From source

Since Passwords is built with
[cutefish-toolkit](https://github.com/cutefishos/cutefish-toolkit), you need to
build and install that first. It also needs Botan 3, Expat, zlib, libsystemd
and the public suffix list, plus libusb if you want hardware keys and
GoogleTest if you want to run the tests.

On Debian:

```sh
sudo apt install cmake ninja-build pkg-config libbotan-3-dev libexpat1-dev \
    zlib1g-dev libsystemd-dev libusb-1.0-0-dev publicsuffix libgtest-dev
```

On Arch Linux:

```sh
sudo pacman -S --needed cmake ninja pkgconf botan expat zlib libusb publicsuffix-list gtest
```

Then build it:

```sh
cmake -B build -G Ninja -DCMAKE_INSTALL_PREFIX=/usr
cmake --build build
sudo cmake --install build
```

In case you don't need hardware keys, add `-DPASSWORDS_HARDWARE_KEYS=OFF`.

## Roadmap

These things aren't supported yet, and contributions are welcome:

- [ ] An SSH agent, so `ssh` and `git` can use the keys you keep in the
      database while it's unlocked
- [ ] A better way to manage permissions: see in one place every site and app
      that you always allow, when you allowed it, and revoke it. For now you can
      only remove apps, item by item
- [ ] Add attachments to an item, for now you can only save the ones it has
- [ ] See the previous versions of an item and go back to one of them, they're
      already kept in the file
- [ ] Move groups
- [ ] Translations, for now it's only in English
- [ ] Have more than one database open at the same time
- [ ] A GPG agent, still to be decided if it makes sense here

## Tests

```sh
cmake -B build-tests -G Ninja -DBUILD_TESTING=ON
cmake --build build-tests
ctest --test-dir build-tests --output-on-failure
```

Always run them through `ctest`, so that they never touch your home directory
or your session. It needs unprivileged user namespaces.

## Releases

Releases are made from the commits, see [how](docs/releases.md).

## License

BSD-3-Clause; see [LICENSE](LICENSE). The generator's word lists are from the
EFF, under CC BY 4.0; see [their license](src/vault/words/LICENSE).
