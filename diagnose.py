#!/usr/bin/env python3

import argparse
import csv
import json
import re
from datetime import datetime, timezone
from pathlib import Path

import yaml


def parse_args():
    parser = argparse.ArgumentParser(description="Incident diagnostics CLI")
    parser.add_argument("--env", required=True, dest="environment")
    parser.add_argument("--from", required=True, dest="time_from")
    parser.add_argument("--to", required=True, dest="time_to")
    parser.add_argument("--out-dir", required=True, dest="out_dir")
    return parser.parse_args()


def parse_time(value):
    if value is None:
        return None

    value = str(value).strip()

    if value.endswith("Z"):
        value = value[:-1] + "+00:00"

    if re.match(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} [+-]\d{4}$", value):
        return datetime.strptime(value, "%Y-%m-%d %H:%M:%S %z")

    if re.match(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$", value):
        return datetime.strptime(value, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)

    try:
        parsed = datetime.fromisoformat(value)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed
    except ValueError:
        return None


def is_in_window(timestamp, start_time, end_time):
    if timestamp is None:
        return False
    return start_time <= timestamp <= end_time


def load_rules():
    with open("config/rules.yaml", "r", encoding="utf-8") as file:
        return yaml.safe_load(file)


def extract_kv_value(line, key):
    match = re.search(rf"\b{re.escape(key)}=([^\s]+)", line)
    if match:
        return match.group(1).strip('"')
    return ""


def parse_log_line(line, file_path):
    line = line.strip()

    if line.startswith("{"):
        try:
            data = json.loads(line)
            return {
                "timestamp": parse_time(data.get("timestamp")),
                "host": data.get("host", ""),
                "service": data.get("service", ""),
                "message": data.get("message", ""),
                "raw": line,
                "file": str(file_path),
            }
        except json.JSONDecodeError:
            return None

    bracket_match = re.match(r"^\[(.*?)\]\s+(.*)$", line)
    if bracket_match:
        timestamp_text = bracket_match.group(1)
        rest = bracket_match.group(2)
        return {
            "timestamp": parse_time(timestamp_text),
            "host": extract_kv_value(rest, "host"),
            "service": extract_kv_value(rest, "service"),
            "message": extract_kv_value(rest, "msg"),
            "raw": line,
            "file": str(file_path),
        }

    worker_match = re.match(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+(.*)$", line)
    if worker_match:
        timestamp_text = worker_match.group(1)
        rest = worker_match.group(2)
        return {
            "timestamp": parse_time(timestamp_text),
            "host": extract_kv_value(rest, "host"),
            "service": extract_kv_value(rest, "service"),
            "message": extract_kv_value(rest, "msg"),
            "raw": line,
            "file": str(file_path),
        }

    iso_match = re.match(r"^(\S+)\s+(.*)$", line)
    if iso_match:
        timestamp_text = iso_match.group(1)
        rest = iso_match.group(2)
        timestamp = parse_time(timestamp_text)

        if timestamp is not None:
            return {
                "timestamp": timestamp,
                "host": extract_kv_value(rest, "host"),
                "service": extract_kv_value(rest, "service"),
                "message": extract_kv_value(rest, "msg"),
                "raw": line,
                "file": str(file_path),
            }

    return None


def read_log_events(environment, start_time, end_time):
    logs_dir = Path("input") / "logs" / environment
    events = []

    if not logs_dir.exists():
        return events

    for path in sorted(logs_dir.iterdir()):
        if not path.is_file():
            continue

        with path.open("r", encoding="utf-8") as file:
            for line in file:
                event = parse_log_line(line, path)

                if event and is_in_window(event["timestamp"], start_time, end_time):
                    events.append(event)

    return events


def read_main_metrics(environment, start_time, end_time):
    metrics_path = Path("input") / "metrics" / f"{environment}.csv"
    rows = []

    if not metrics_path.exists():
        return rows

    with metrics_path.open("r", encoding="utf-8", newline="") as file:
        reader = csv.DictReader(file)

        for row in reader:
            timestamp = parse_time(row.get("timestamp"))

            if row.get("environment") == environment and is_in_window(timestamp, start_time, end_time):
                rows.append(row)

    return rows


def read_dependency_metrics(environment, start_time, end_time):
    metrics_path = Path("input") / "metrics" / f"{environment}-dependencies.csv"
    rows = []

    if not metrics_path.exists():
        return rows

    with metrics_path.open("r", encoding="utf-8", newline="") as file:
        reader = csv.DictReader(file)

        for row in reader:
            timestamp = parse_time(row.get("timestamp"))

            if row.get("environment") != environment:
                continue

            if not is_in_window(timestamp, start_time, end_time):
                continue

            try:
                row["value"] = float(row.get("value", ""))
            except ValueError:
                continue

            row["_timestamp"] = timestamp
            rows.append(row)

    return rows


def make_evidence(event):
    return f'{event["file"]}: {event["raw"]}'


def find_log_findings(events, rules):
    findings = []

    critical_patterns = rules.get("log_rules", {}).get("critical_patterns", [])

    for rule in critical_patterns:
        evidence = []

        for event in events:
            raw_line = event["raw"]

            if any(pattern in raw_line for pattern in rule.get("match_any", [])):
                evidence.append(make_evidence(event))

        if evidence:
            findings.append({
                "id": rule["id"],
                "severity": "critical",
                "title": rule["title"],
                "source": "logs",
                "service": "",
                "evidence": sorted(set(evidence)),
            })

    return findings


def find_correlation_findings(events, dependency_metrics, rules):
    findings = []

    for rule in rules.get("correlation_rules", []):
        log_matches = []
        metric_matches = []

        for event in events:
            if event.get("service") != rule.get("service"):
                continue

            raw_line = event["raw"]

            if any(pattern in raw_line for pattern in rule.get("log_match_any", [])):
                log_matches.append(event)

        for metric in dependency_metrics:
            if metric.get("service") != rule.get("service"):
                continue

            if metric.get("metric") != rule.get("metric_name"):
                continue

            if metric.get("value", 0) >= float(rule.get("metric_gte", 0)):
                metric_matches.append(metric)

        evidence = []
        max_diff_seconds = int(rule.get("within_minutes", 0)) * 60

        for event in log_matches:
            for metric in metric_matches:
                diff = abs((event["timestamp"] - metric["_timestamp"]).total_seconds())

                if diff <= max_diff_seconds:
                    evidence.append(make_evidence(event))
                    evidence.append(
                        f'metric: {metric["_timestamp"].isoformat()} '
                        f'service={metric["service"]} '
                        f'{metric["metric"]}={metric["value"]}{metric.get("unit", "")}'
                    )
                    break

        if evidence:
            findings.append({
                "id": rule["id"],
                "severity": rule.get("severity", "warning"),
                "title": rule["title"],
                "source": "logs+metrics",
                "service": rule.get("service", ""),
                "evidence": sorted(set(evidence)),
            })

    return findings


def collect_services_impacted(findings):
    services = set()

    for finding in findings:
        if finding.get("service"):
            services.add(finding["service"])

        for evidence in finding.get("evidence", []):
            if "service=api" in evidence or '"service":"api"' in evidence:
                services.add("api")
            if "service=edge" in evidence or '"service":"edge"' in evidence:
                services.add("edge")
            if "service=postgres" in evidence or '"service":"postgres"' in evidence:
                services.add("postgres")

    return sorted(services)


def build_report(args, findings, log_count, metric_count):
    critical_count = sum(1 for item in findings if item["severity"] == "critical")
    warning_count = sum(1 for item in findings if item["severity"] == "warning")

    if critical_count > 0:
        status = "critical"
        exit_code = 2
    elif warning_count > 0:
        status = "warning"
        exit_code = 1
    else:
        status = "ok"
        exit_code = 0

    report = {
        "environment": args.environment,
        "window": {
            "from": args.time_from,
            "to": args.time_to,
        },
        "status": status,
        "summary": {
            "critical_count": critical_count,
            "warning_count": warning_count,
            "log_events_processed": log_count,
            "metric_points_processed": metric_count,
        },
        "services_impacted": collect_services_impacted(findings),
        "findings": findings,
    }

    return report, exit_code


def write_json_report(report, out_dir):
    report_path = Path(out_dir) / "report.json"

    with report_path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=2)


def write_csv_report(report, out_dir):
    report_path = Path(out_dir) / "report.csv"

    with report_path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=["id", "severity", "title", "source", "evidence_count"],
        )
        writer.writeheader()

        for finding in report["findings"]:
            writer.writerow({
                "id": finding.get("id", ""),
                "severity": finding.get("severity", ""),
                "title": finding.get("title", ""),
                "source": finding.get("source", ""),
                "evidence_count": len(finding.get("evidence", [])),
            })


def main():
    args = parse_args()
    start_time = parse_time(args.time_from)
    end_time = parse_time(args.time_to)

    Path(args.out_dir).mkdir(parents=True, exist_ok=True)

    rules = load_rules()
    log_events = read_log_events(args.environment, start_time, end_time)
    main_metrics = read_main_metrics(args.environment, start_time, end_time)
    dependency_metrics = read_dependency_metrics(args.environment, start_time, end_time)

    findings = []
    findings.extend(find_log_findings(log_events, rules))
    findings.extend(find_correlation_findings(log_events, dependency_metrics, rules))

    report, exit_code = build_report(
        args=args,
        findings=findings,
        log_count=len(log_events),
        metric_count=len(main_metrics) + len(dependency_metrics),
    )

    write_json_report(report, args.out_dir)
    write_csv_report(report, args.out_dir)

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
