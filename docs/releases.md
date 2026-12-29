# Releases

Versions and the changelog come from the
[Conventional Commits](https://www.conventionalcommits.org) on `main`: a `fix`
raises the last number and a `feat` the middle one. Until 1.0, a breaking
change raises the middle one too.

## Release

1. With each push to `main`, the Release workflow opens a pull request with the
   next version and its changelog, or updates the one that's open.
2. Merging it tags the version, for example `v0.1.0`, and creates the release
   as a draft.
3. The package is built, tested and installed on Debian 13, for `amd64` and
   `arm64`.
4. The release is published with both packages and their checksums. If
   something fails it stays as a draft, and the failed jobs can be run again.

## Nightly

Each night the same packages are built from `main`, as long as there are new
commits since the last nightly. They replace the ones in the `nightly` release.

A nightly is versioned after its commit, so `apt` sees it as newer than the
release before it, and older than the next one.

## Packaging

`packaging/debian` is the Debian packaging. To build the package on Debian 13:

```sh
sudo packaging/install-build-deps.sh
packaging/build-deb.sh out
```

The first one adds the Cutefish APT repository, since the toolkit comes from
there. The second one builds the last commit, not what you haven't committed
yet.
