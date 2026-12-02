#!/usr/bin/env sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
mkdir -p "$ROOT/backend/wheelhouse"
python3.12 -m pip download --dest "$ROOT/backend/wheelhouse" -r "$ROOT/backend/requirements.txt"
