#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

PYTHON_BIN="${PYTHON_BIN:-python3}"

if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  echo "[ERROR] python3 is required"
  exit 1
fi

if [[ -f requirements.txt ]]; then
  "$PYTHON_BIN" -m pip install -r requirements.txt >/dev/null
fi

rm -rf out
mkdir -p out

run_case() {
  local env_name="$1"
  local time_from="$2"
  local time_to="$3"
  local expected_exit="$4"
  local expected_status="$5"

  local out_dir="out/${env_name}"
  mkdir -p "$out_dir"

  set +e
  "$PYTHON_BIN" diagnose.py     --env "$env_name"     --from "$time_from"     --to "$time_to"     --out-dir "$out_dir"
  local rc=$?
  set -e

  if [[ "$rc" -ne "$expected_exit" ]]; then
    echo "[ERROR] ${env_name}: expected exit ${expected_exit}, got ${rc}"
    exit 1
  fi

  if [[ ! -f "${out_dir}/report.json" ]]; then
    echo "[ERROR] ${env_name}: missing ${out_dir}/report.json"
    exit 1
  fi

  if [[ ! -f "${out_dir}/report.csv" ]]; then
    echo "[ERROR] ${env_name}: missing ${out_dir}/report.csv"
    exit 1
  fi

  "$PYTHON_BIN" - <<'PY' "$out_dir/report.json" "$env_name" "$expected_status"
import json
import sys
from pathlib import Path

report_path = Path(sys.argv[1])
env_name = sys.argv[2]
expected_status = sys.argv[3]

data = json.loads(report_path.read_text())

required_top = ["environment", "window", "status", "summary", "findings", "services_impacted"]
for key in required_top:
    if key not in data:
        raise SystemExit(f"[ERROR] {env_name}: missing key {key} in report.json")

if data["environment"] != env_name:
    raise SystemExit(f"[ERROR] {env_name}: environment mismatch in report.json")

if data["status"] != expected_status:
    raise SystemExit(f"[ERROR] {env_name}: expected status {expected_status}, got {data['status']}")

summary = data["summary"]
for key in ["critical_count", "warning_count", "log_events_processed", "metric_points_processed"]:
    if key not in summary:
        raise SystemExit(f"[ERROR] {env_name}: summary missing key {key}")

if not isinstance(data["findings"], list):
    raise SystemExit(f"[ERROR] {env_name}: findings must be a list")

if not isinstance(data["services_impacted"], list):
    raise SystemExit(f"[ERROR] {env_name}: services_impacted must be a list")

if env_name == "prod":
    ids = {item.get("id") for item in data["findings"]}
    required_ids = {"db_pool_exhaustion", "nginx_502_burst", "db_connection_saturation"}
    missing = required_ids - ids
    if missing:
        raise SystemExit(f"[ERROR] prod: missing required findings {sorted(missing)}")

    impacted = set(data["services_impacted"])
    for service in ["api", "edge", "postgres"]:
        if service not in impacted:
            raise SystemExit(f"[ERROR] prod: expected {service} in services_impacted")
PY

  echo "[OK] ${env_name} validated"
}

run_case "prod" "2026-03-18T10:15:00Z" "2026-03-18T10:40:00Z" 2 "critical"
run_case "stage" "2026-03-18T10:15:00Z" "2026-03-18T10:40:00Z" 0 "ok"

echo "[OK] all validation checks passed"
