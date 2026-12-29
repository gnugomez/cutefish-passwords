The rules in the parent repository's
[AGENTS.md](https://github.com/cutefishos/cutefish/blob/main/AGENTS.md)
and its [Design Rules](https://github.com/cutefishos/cutefish/blob/main/docs/design-rules.md)
apply here. This file adds what is particular to Passwords.

## Tests

- Run tests only through `ctest`, in a build directory of your own:
  `ctest --test-dir <build> --output-on-failure`. Never run a test
  binary directly, not even with a filter.
- No test may touch the real home directory, `~/.config/cutefish`, the
  XDG directories, the session or system bus, the keyring, the runtime
  directory's sockets, browsers' manifest directories, `/etc/pam.d` or a
  USB device. Every file a test uses lives in a temporary directory it
  creates; bus tests run on a private `dbus-daemon` started from the
  test's own configuration.
- Register a test binary with `passwords_add_test(<target> <kind> ...)` in
  its layer's `tests/<layer>/CMakeLists.txt`. Pure logic tests never go
  into a scenario or layout binary. Mark a binary that opens a bus
  connection `BUS`: it then refuses to run on any bus but a private one.
- Take scratch directories from `tests/common/scratch_dir.h`, never a
  hard-coded `/tmp` path, and fake timers from
  `tests/common/fake_timers.h`: a test never waits for real time to pass.
- Library code takes every path, bus and device list as a parameter and
  never computes one from the user's home. Only the entry points,
  `src/main.cpp` and `src/browser/host_main.cpp`, ask for real locations.
- To run the application beside the installed one, give it
  `--config <file>`: it is then a separate instance with its own bus
  name, socket and backups, and it writes no keyring activation file.

## Layers

- Each layer in `src/<layer>` uses only the layers listed before it in
  [docs/architecture.md](docs/architecture.md#layers). Check a new
  include against that table; never include upwards.
- Nothing below `app` knows the event loop; nothing below `ui` knows a
  view. `ui` views are passive and are wired by `shell`.
- Include paths are rooted at `src/`. The toolkit's headers are included
  as `"ui/..."` and `"base/..."` too, so never give a file a name a
  toolkit header already has.
- Keep each file under about 1000 lines; split by subject first, as a
  pure move in its own commit.

## Cryptography and secrets

- Never implement a cryptographic primitive. Ciphers, hashes, key
  derivation and random numbers come from Botan 3.
- Never log, print or put in a test name a password, key, secret, URL
  or entry title. Secrets that leave the database go through the
  clipboard guard, the keyring or the browser bridge only. A text field
  that can show a secret is a `ui::SecretField` marked secret: its copy
  goes to the guard (or nowhere) and it never feeds the primary
  selection.

## Documentation

- Keep the documentation up to date in the same commit as the change that
  makes it wrong or incomplete:
  - what a user sees or sets: [README.md](README.md) and
    [docs/usage.md](docs/usage.md), with the pages it links to
  - layers, the session, saving, the browser protocol or the keyring:
    [docs/architecture.md](docs/architecture.md), its charts included
  - what is protected, or from whom: [SECURITY.md](SECURITY.md)
- When something from the roadmap is done, take it out of the README's
  Roadmap and of "Not built yet" in the architecture document.
- Screenshots come from the capture tests, with made-up entries, never from a
  real database. Take them again when the view they show changes:
  `cmake -B <build> -DBUILD_TESTING=ON -DPASSWORDS_CAPTURE_DIRECTORY=<dir>`,
  build it, then `ctest --test-dir <build> -L capture`.
- Write plainly and without fillers. Charts are small Mermaid ones, and the
  architecture document has no emojis.

## Names

Never name a third-party application, product or vendor in code,
comments, tests, file names or commit messages; describe the behavior
instead. Format and standard names (KDBX, Argon2, RFC 6238, otpauth,
Secret Service) are fine. The exception is an identifier a deliberate
integration cannot work without, such as the browser extension's host
name, extension IDs, its group and custom-data names, or a browser's
manifest directory. Such identifiers live only in `src/browser`
(`protocol.h`, `manifest.cpp`, `entry_access.h`, `entry_fields.h`,
`client_*.cpp`) and `src/secrets/compat.h`, and in the tests of those
files.
