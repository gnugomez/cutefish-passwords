#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Jordi Gomez <gnugomez@gmail.com>
# SPDX-License-Identifier: BSD-3-Clause

"""Lists the known advisories of distribution packages that are not reviewed.

Usage: advisories.py <ecosystem> <reviewed file> < "<source package> <version>" lines

Fails when there is one. The advisories come from https://osv.dev.
"""

import json
import sys
import urllib.request


def query(ecosystem, package, version):
    request = {"version": version, "package": {"name": package, "ecosystem": ecosystem}}
    found = []
    while True:
        with urllib.request.urlopen("https://api.osv.dev/v1/query", json.dumps(request).encode(), timeout=60) as reply:
            answer = json.load(reply)
        found += answer.get("vulns", [])
        if not answer.get("next_page_token"):
            return found
        request["page_token"] = answer["next_page_token"]


def main():
    ecosystem, reviewed_path = sys.argv[1:]
    with open(reviewed_path, encoding="utf-8") as file:
        reviewed = {line.split()[0] for line in file if line.strip() and not line.startswith("#")}
    packages = [line.split() for line in sys.stdin if line.strip()]
    if not packages:
        sys.exit("No packages to check")

    known = set()
    new = 0
    for package, version in packages:
        for advisory in query(ecosystem, package, version):
            name = advisory["id"].removeprefix("DEBIAN-")
            known.add(name)
            if name not in reviewed:
                new += 1
                print(f"{package} {version}: {name}\n    {advisory.get('details', '').strip()}\n")

    for name in sorted(reviewed - known):
        print(f"{name} no longer applies and can be removed from {reviewed_path}")
    if new:
        sys.exit(f"{new} advisories to review")
    print("Nothing new")


if __name__ == "__main__":
    main()
