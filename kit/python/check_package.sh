#!/bin/sh
# SPDX-License-Identifier: Apache-2.0 OR MIT
# Builds the package and runs it directly from the wheel.
# Usage: check_package.sh PYTHON. Needs uv, and works without a network.
set -eu
unset CDPATH

python=$1
here=$(cd "$(dirname "$0")" && pwd)
# Python normalizes PYTHONPATH. Use the same spelling for the wheel check
# when TMPDIR ends with a slash or names a relative directory.
temp=$(cd "${TMPDIR:-/tmp}" && pwd -P)
work=$(mktemp -d "${temp%/}/hfc.XXXXXXXX")
trap 'rm -rf "$work"' EXIT

# Built from a copy, so that no build folder is left beside the sources.
mkdir "$work/source"
cp -R "$here/src" "$here/pyproject.toml" "$here/README.md" "$here"/LICENSE-* "$work/source/"
uv build --offline --quiet --python "$python" --out-dir "$work/dist" "$work/source"

set -- "$work"/dist/*.whl
[ "$#" -eq 1 ] && [ -f "$1" ] || { echo "Expected one wheel." >&2; exit 1; }
wheel=$1
"$python" -m zipfile -l "$wheel" > "$work/content"
for name in py.typed licenses/LICENSE-APACHE licenses/LICENSE-MIT; do
    grep -Fq "$name" "$work/content" || { echo "the wheel lacks $name" >&2; exit 1; }
done

# This pure Python wheel is importable as a zip. Keep the checkout off sys.path.
cd "$work"
export PYTHONPATH="$wheel"
"$python" -P -c 'import hybrid_file_crypto as h, os; assert h.__file__.startswith(os.environ["PYTHONPATH"] + os.sep)'
"$python" -P "$here/examples/archive.py"
hfc() { "$python" -P -m hybrid_file_crypto "$@"; }
hfc keygen encryption --suite hybrid-p384 --out bob
hfc keygen signing --suite hybrid-p384 --out ann
hfc policy --purpose archive --suite hybrid-p384 --signed --out policy
hfc seal --policy policy --purpose archive --to bob.pub --sign ann --in "$wheel" --out sealed
hfc open --policy policy --purpose archive --key bob --trust ann.pub --in sealed --out opened
cmp "$wheel" opened
mkdir -p "$here/dist"
cp "$work"/dist/hybrid_file_crypto-* "$here/dist/"
echo "package: ok"
