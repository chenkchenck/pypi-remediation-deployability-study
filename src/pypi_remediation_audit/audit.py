#!/usr/bin/env python3
"""Audit whether OSV-declared PyPI fixed releases are present and downloadable."""
from __future__ import annotations
import argparse, csv, json, logging, re, sys, time, urllib.error, urllib.parse, urllib.request, zipfile
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Iterable

OSV_ZIP = "https://storage.googleapis.com/osv-vulnerabilities/PyPI/all.zip"
PYPI_JSON = "https://pypi.org/pypi/{project}/{version}/json"
USER_AGENT = "PyPI-Remediation-Audit-Research/0.1 (academic reproducibility; contact: not-provided)"

try:
    from packaging.version import Version, InvalidVersion
except ImportError:
    Version = None
    InvalidVersion = Exception


def canonicalize_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", (name or "").lower())


def iter_fixed_events(record: dict[str, Any]) -> Iterable[dict[str, Any]]:
    """Yield explicit fixed events only. Never reinterpret last_affected/limit as fixed."""
    for affected in record.get("affected") or []:
        pkg = affected.get("package") or {}
        if pkg.get("ecosystem") != "PyPI" or not pkg.get("name"):
            continue
        for range_obj in affected.get("ranges") or []:
            if range_obj.get("type") != "ECOSYSTEM":
                continue
            for event in range_obj.get("events") or []:
                if isinstance(event, dict) and event.get("fixed"):
                    yield {
                        "package": pkg["name"],
                        "fixed_version": str(event["fixed"]),
                        "range_type": range_obj.get("type"),
                        "range_repo": range_obj.get("repo", ""),
                        "source": "affected.ranges.events.fixed",
                    }


def extract_targets(record: dict[str, Any]) -> list[dict[str, Any]]:
    """Deduplicate explicit fixed events; keep version-list-only records separate."""
    targets: dict[tuple[str, str], dict[str, Any]] = {}
    for item in iter_fixed_events(record):
        key = (canonicalize_name(item["package"]), item["fixed_version"])
        targets[key] = item
    return list(targets.values())


def request_json(url: str, retries: int = 4, timeout: int = 30) -> dict[str, Any]:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    last_error = None
    for attempt in range(retries):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            last_error = exc
            if exc.code == 404:
                raise
            if exc.code not in (429, 500, 502, 503, 504):
                raise
            retry_after = exc.headers.get("Retry-After")
            delay = float(retry_after) if retry_after and retry_after.isdigit() else min(2 ** attempt, 20)
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            last_error = exc
            delay = min(2 ** attempt, 20)
        if attempt < retries - 1:
            time.sleep(delay)
    raise RuntimeError(f"Request failed after {retries} attempts: {url}: {last_error}")


def download_osv_zip(destination: Path) -> Path:
    destination.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(OSV_ZIP, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=120) as response, destination.open("wb") as out:
        while True:
            chunk = response.read(1024 * 1024)
            if not chunk:
                break
            out.write(chunk)
    return destination


def load_records(zip_path: Path, limit: int | None = None) -> Iterable[dict[str, Any]]:
    count = 0
    with zipfile.ZipFile(zip_path) as archive:
        for member in archive.namelist():
            if not member.lower().endswith(".json"):
                continue
            try:
                with archive.open(member) as stream:
                    record = json.load(stream)
                if isinstance(record, dict) and record.get("id"):
                    yield record
                    count += 1
                    if limit and count >= limit:
                        return
            except (json.JSONDecodeError, UnicodeDecodeError, KeyError) as exc:
                logging.warning("Skipping malformed JSON %s: %s", member, exc)


def inspect_release(project: str, version: str, pause: float = 0.15) -> dict[str, Any]:
    url = PYPI_JSON.format(project=urllib.parse.quote(project, safe=""), version=urllib.parse.quote(version, safe=""))
    time.sleep(max(0.0, pause))
    try:
        data = request_json(url)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {"registry_status": "not_found", "file_count": 0, "wheel_count": 0, "sdist_count": 0,
                    "all_files_yanked": "", "requires_python_values": "", "file_types": "", "files": ""}
        raise
    info = data.get("info") or {}
    files = data.get("urls") or []
    if not files:
        files = (data.get("releases") or {}).get(version) or []
    yanked = [bool(f.get("yanked", False)) for f in files]
    reqs = sorted({str(f.get("requires_python") or "") for f in files})
    types = sorted({str(f.get("packagetype") or "unknown") for f in files})
    return {
        "registry_status": "found",
        "file_count": len(files),
        "wheel_count": sum(f.get("packagetype") == "bdist_wheel" for f in files),
        "sdist_count": sum(f.get("packagetype") == "sdist" for f in files),
        "all_files_yanked": (all(yanked) if yanked else "no_files"),
        "any_file_yanked": (any(yanked) if yanked else "no_files"),
        "requires_python_values": " ; ".join(reqs),
        "file_types": " ; ".join(types),
        "files": " ; ".join(str(f.get("filename", "")) for f in files),
        "project_requires_python_latest": info.get("requires_python") or "",
    }


def analyze_record(record: dict[str, Any], pause: float = 0.15) -> list[dict[str, Any]]:
    rows = []
    for target in extract_targets(record):
        row = {
            "osv_id": record.get("id", ""),
            "modified": record.get("modified", ""),
            "published": record.get("published", ""),
            "withdrawn": record.get("withdrawn", ""),
            "package": target["package"],
            "fixed_version": target["fixed_version"],
            "fixed_event_source": target["source"],
            "references": " ; ".join((r or {}).get("url", "") for r in record.get("references") or []),
        }
        try:
            row.update(inspect_release(target["package"], target["fixed_version"], pause=pause))
            row["check_error"] = ""
        except Exception as exc:
            row.update({"registry_status": "check_error", "check_error": f"{type(exc).__name__}: {exc}"})
        rows.append(row)
    return rows


def write_outputs(rows: list[dict[str, Any]], output_dir: Path) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "remediation_audit.json"
    csv_path = output_dir / "remediation_audit.csv"
    json_path.write_text(json.dumps(rows, ensure_ascii=False, indent=2), encoding="utf-8")
    fields = sorted({key for row in rows for key in row})
    with csv_path.open("w", newline="", encoding="utf-8-sig") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zip", type=Path, help="Use an already downloaded OSV PyPI all.zip")
    parser.add_argument("--download", action="store_true", help="Download current OSV PyPI all.zip")
    parser.add_argument("--limit-records", type=int, default=None, help="Limit records for a smoke test")
    parser.add_argument("--limit-targets", type=int, default=None, help="Limit fixed-version checks")
    parser.add_argument("--pause", type=float, default=0.15, help="Delay between PyPI requests")
    parser.add_argument("--output", type=Path, default=Path("output"))
    args = parser.parse_args()
    if Version is None:
        print("Missing dependency. Install with: python -m pip install -r requirements.txt", file=sys.stderr)
        return 2
    zip_path = args.zip or Path("data/PyPI-all.zip")
    if args.download or not zip_path.exists():
        print(f"Downloading OSV data to {zip_path} ...")
        download_osv_zip(zip_path)
    rows: list[dict[str, Any]] = []
    checked = 0
    for record in load_records(zip_path, args.limit_records):
        for row in analyze_record(record, pause=args.pause):
            rows.append(row)
            checked += 1
            if checked % 25 == 0:
                print(f"Checked {checked} fixed-version targets", file=sys.stderr)
            if args.limit_targets and checked >= args.limit_targets:
                break
        if args.limit_targets and checked >= args.limit_targets:
            break
    write_outputs(rows, args.output)
    print(f"Records/targets audited: {len(rows)}")
    print(f"CSV: {args.output / 'remediation_audit.csv'}")
    print(f"JSON: {args.output / 'remediation_audit.json'}")
    return 0

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    raise SystemExit(main())
