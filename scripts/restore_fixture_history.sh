#!/usr/bin/env bash
# Restore the commit history of target-repo/ from the bundle beside this
# script.
#
# target-repo/ is the deliberately vulnerable subject the pipeline scans.
# Its history matters: the TruffleHog container runs in git mode
# (`trufflehog git file:///scan`), so it reads commits rather than the
# working tree, and the planted credential lives in the commit
# "Update API keys and database credentials". Without the history that
# scanner finds nothing and the secrets count drops to zero.
#
# A nested .git cannot be committed to the outer repository as anything
# but a gitlink, which would leave the fixture's files out altogether, so
# the history ships as a bundle and is unpacked here instead.
#
# Usage:  bash scripts/restore_fixture_history.sh

set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(dirname "$here")"
bundle="$here/target-repo-history.bundle"
target="$root/target-repo"

if [ ! -f "$bundle" ]; then
    echo "error: bundle not found at $bundle" >&2
    exit 1
fi

if [ -d "$target/.git" ]; then
    echo "target-repo already has a .git directory; nothing to do."
    echo "Remove it first if you want to restore from the bundle."
    exit 0
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

git clone --quiet "$bundle" "$tmp/target-repo"
mv "$tmp/target-repo/.git" "$target/.git"

# The clone's origin points at the bundle, which is not a remote worth
# keeping.
git -C "$target" remote remove origin 2>/dev/null || true
git -C "$target" reset --hard --quiet HEAD

echo "Restored $(git -C "$target" rev-list --count HEAD) commits:"
git -C "$target" log --oneline
echo
echo "TruffleHog can now scan the history."
