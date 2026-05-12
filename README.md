# Candidate Task 02 - Incident diagnostics automation

## Scenario
Your team manually gathers logs and metrics during incidents. The process is slow, error-prone, and inconsistent between engineers.
You need to build a small CLI tool in Python that automates diagnostics for a selected environment and time window.

## Goals of the CLI
1. loads logs, metrics, incidents, hosts, topology, and analysis rules from the provided files,
2. filters data to the selected environment and time window,
3. correlates logs and metrics,
4. detects warnings and critical findings using `config/rules.yaml`,
5. enriches findings with affected services and dependency context,
6. generates both:
   - `report.json`
   - `report.csv`
7. exits with
   - `0` when no findings are detected,
   - `1` when only warnings are detected,
   - `2` when at least one critical finding is detected.

## Required CLI interface
Your solution must be runnable exactly like this:

```bash
python3 diagnose.py   --env prod   --from 2026-03-18T10:15:00Z   --to 2026-03-18T10:40:00Z   --out-dir out/prod
```

The same interface must work for `stage` and `dev`.

## Expected report.json contract
Your `report.json` must contain at least the following fields:

```json
{
  "environment": "prod",
  "window": {
    "from": "2026-03-18T10:15:00Z",
    "to": "2026-03-18T10:40:00Z"
  },
  "status": "critical",
  "summary": {
    "critical_count": 2,
    "warning_count": 1,
    "log_events_processed": 0,
    "metric_points_processed": 0
  },
  "services_impacted": ["api", "edge", "postgres"],
  "findings": [
    {
      "id": "db_pool_exhaustion",
      "severity": "critical",
      "evidence": ["..."]
    }
  ]
}
```

## Expected report.csv contract
The CSV must contain a header and one row per finding with these columns:

```text
id,severity,title,source,evidence_count
```

Additional columns are allowed

## Quick local validation
Run:

```bash
bash scripts/validate-solution.sh
```

## Notes
- `diagnose.py` is intentionally provided only as a stub
- You may restructure the code, but the command above must continue to work
