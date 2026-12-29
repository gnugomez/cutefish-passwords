#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

# Builds the Debian package of the committed HEAD, tests included, into a
# directory:
#
#   packaging/build-deb.sh out             # the version in CMakeLists.txt
#   packaging/build-deb.sh --nightly out   # versioned after the commit
set -Eeuo pipefail

nightly=false
if [[ "${1:-}" == --nightly ]]; then
    nightly=true
    shift
fi
mkdir -p "${1:?an output directory is needed}"
out="$(cd "$1" && pwd)"
cd "$(dirname "${BASH_SOURCE[0]}")/.."

version="$(git show HEAD:CMakeLists.txt | sed -n 's/^project(.* VERSION \([0-9.]*\) .*/\1/p')"
[[ -n "$version" ]] || { echo "No version in CMakeLists.txt" >&2; exit 1; }
if [[ "$nightly" == true ]]; then
    commit="$(TZ=UTC git log -1 --date=format-local:%Y%m%d%H%M%S --format=%cd.%h --abbrev=7)"
    # A nightly sorts after the release it follows, and before a release
    # that isn't out yet.
    if git rev-parse --quiet --verify "refs/tags/v$version" > /dev/null; then
        version="$version+git$commit"
    else
        version="$version~git$commit"
    fi
fi

# Not in /tmp, which the tests hide.
work="$(mktemp -d -p "$out" build.XXXXXX)"
trap 'rm -rf "$work"' EXIT
tree="$work/cutefish-passwords"
mkdir "$tree"
git archive HEAD | tar -x -C "$tree"
mv "$tree/packaging/debian" "$tree/debian"
cat > "$tree/debian/changelog" <<EOF
cutefish-passwords ($version) trixie; urgency=medium

  * Built from commit $(git rev-parse HEAD).

 -- Jordi Gomez <gnugomez@gmail.com>  $(git log -1 --format=%cD)
EOF

(cd "$tree" && dpkg-buildpackage --build=binary --no-sign)
mv "$work"/*.deb "$out/"
