# Passwords

A password manager for Cutefish Desktop. It keeps logins, one-time codes and
notes in a single encrypted KDBX 4 file that you own, so the same file opens
in any other program that reads the format, on any device.

## Dependencies

Passwords uses cutefish-toolkit, Botan 3, Expat and zlib; GoogleTest for the
tests.

```sh
sudo pacman -S --needed cmake ninja botan expat zlib gtest
```

## Build and install

```sh
cmake -B build -G Ninja -DCMAKE_INSTALL_PREFIX=/usr -DBUILD_TESTING=OFF
cmake --build build
sudo cmake --install build
```

## Tests

```sh
cmake -B build-tests -G Ninja -DBUILD_TESTING=ON
cmake --build build-tests
ctest --test-dir build-tests --output-on-failure
```

Run the tests only through `ctest`.

## Documentation

[Architecture](docs/architecture.md).

## License

BSD-3-Clause; see [LICENSE](LICENSE).
