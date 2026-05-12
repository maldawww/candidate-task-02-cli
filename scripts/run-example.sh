#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

python3 diagnose.py \
  --env prod \
  --from 2026-03-18T10:15:00Z \
  --to 2026-03-18T10:40:00Z \
  --out-dir out/prod
