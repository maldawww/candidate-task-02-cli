#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
rm -rf "$ROOT_DIR/out"
mkdir -p "$ROOT_DIR/out"
echo "[OK] output directory reset"
