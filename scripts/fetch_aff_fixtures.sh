#!/bin/bash
# Fetches the two test images of AFFLIBv3 that the tests of `aff` read, from the commit pinned in
# external/refs/repos/sshock__AFFLIBv3.commit. The repository does not hold them.
set -euo pipefail
cd "$(dirname "$0")/.."

commit=$(<external/refs/repos/sshock__AFFLIBv3.commit)
dest="external/refs/repos/sshock__AFFLIBv3@$commit/tests"
mkdir -p "$dest"
for name in encrypted.aff encrypted.raw; do
    curl -sSfL --retry 3 -o "$dest/$name" \
        "https://raw.githubusercontent.com/sshock/AFFLIBv3/$commit/tests/$name"
done
