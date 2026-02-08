#!/usr/bin/env python3
"""
Unified security scanner: runs ProjectDiscovery dnsx (DNS) then httpx (HTTP probing).
Uses subprocess to invoke the Go binaries, captures IP, tech stack, title,
redirects, and DNS records; filters generic TXT/SOA/MX; writes results.json.
"""

import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

# -----------------------------------------------------------------------------
# Binary paths: when running in Docker, Go installs to $HOME/go/bin.
# We expect PATH to include that, or set DNSX_BIN / HTTPX_BIN env vars.
# -----------------------------------------------------------------------------
DNSX_BIN = os.environ.get("DNSX_BIN", "dnsx")
HTTPX_BIN = os.environ.get("HTTPX_BIN", "httpx")

# Generic DNS record targets to exclude (case-insensitive substrings)
GENERIC_DNS_FILTER = re.compile(
    r"google|microsoft|amazonses|outlook|awsdns",
    re.IGNORECASE,
)

RESULTS_FILE = os.environ.get("RESULTS_FILE", "results.json")


def _run_dnsx(hosts_file: str, dns_output_path: str) -> None:
    """
    Run dnsx on the list of hosts. Writes JSONL to dns_output_path.
    Uses -recon to get A, AAAA, CNAME, NS, TXT, MX, SOA, etc., and -resp for values.
    """
    cmd = [
        DNSX_BIN,
        "-l", hosts_file,
        "-json",
        "-recon",
        "-resp",
        "-silent",
    ]
    with open(dns_output_path, "w") as f:
        proc = subprocess.run(
            cmd,
            stdout=f,
            stderr=subprocess.PIPE,
            text=True,
            timeout=600,
        )
    if proc.returncode != 0 and proc.stderr:
        sys.stderr.write(f"dnsx stderr: {proc.stderr}\n")


def _run_httpx(resolved_hosts_path: str, httpx_output_path: str) -> None:
    """
    Run httpx on the resolved hostnames (one per line). Reads from file and
    writes JSONL with title, tech-detect, status-code, location, redirect chain.
    """
    cmd = [
        HTTPX_BIN,
        "-l", resolved_hosts_path,
        "-json",
        "-title",
        "-td",  # tech-detect
        "-sc",  # status-code
        "-location",
        "-fr",   # follow-redirects
        "-include-chain",  # redirect chain in JSON
        "-silent",
    ]
    with open(httpx_output_path, "w") as f:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=f,
            stderr=subprocess.PIPE,
            text=True,
            timeout=900,
        )
    if proc.returncode != 0 and proc.stderr:
        sys.stderr.write(f"httpx stderr: {proc.stderr}\n")


def _get_resolved_hosts_from_dns(dns_output_path: str) -> list[str]:
    """Read dnsx JSONL and return unique hostnames that have at least one response."""
    hosts = set()
    path = Path(dns_output_path)
    if not path.exists():
        return []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                # dnsx JSON may use "host" or "hostname"
                h = obj.get("host") or obj.get("hostname") or obj.get("input")
                if h:
                    hosts.add(h)
            except json.JSONDecodeError:
                continue
    return sorted(hosts)


def _is_generic_dns_value(value: str) -> bool:
    """True if value should be filtered (generic provider)."""
    if not value or not isinstance(value, str):
        return True
    return bool(GENERIC_DNS_FILTER.search(value))


def _filter_dns_records(records: dict[str, Any]) -> dict[str, Any]:
    """
    For TXT, SOA, and MX, exclude entries whose value/target contains
    generic provider names (google, microsoft, amazonses, outlook, awsdns).
    """
    filtered = {}
    generic_keys = {"txt", "soa", "mx"}
    for key, val in records.items():
        key_lower = key.lower()
        if key_lower not in generic_keys:
            filtered[key] = val
            continue
        if isinstance(val, list):
            filtered[key] = [
                v for v in val
                if not _is_generic_dns_value(str(v) if not isinstance(v, dict) else json.dumps(v))
            ]
        elif isinstance(val, str):
            filtered[key] = val if not _is_generic_dns_value(val) else []
        else:
            filtered[key] = val
    return filtered


def _parse_dns_jsonl(dns_output_path: str) -> dict[str, dict[str, Any]]:
    """
    Parse dnsx JSONL into a map: host -> { record_type -> values }.
    Applies filter for TXT, SOA, MX.
    """
    by_host: dict[str, dict[str, Any]] = {}
    path = Path(dns_output_path)
    if not path.exists():
        return by_host
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            host = obj.get("host") or obj.get("hostname") or obj.get("input")
            if not host:
                continue
            if host not in by_host:
                by_host[host] = {}
            # Copy all fields that look like DNS data (skip host, timestamp, etc.)
            skip = {"host", "hostname", "input", "timestamp"}
            for k, v in obj.items():
                if k in skip or v is None:
                    continue
                if k not in by_host[host]:
                    by_host[host][k] = []
                if isinstance(v, list):
                    by_host[host][k].extend(v)
                else:
                    by_host[host][k].append(v)
    # Normalize to lists and apply filter
    for host in by_host:
        rec = by_host[host]
        by_host[host] = _filter_dns_records(rec)
    return by_host


def _parse_httpx_jsonl(httpx_output_path: str) -> dict[str, dict[str, Any]]:
    """
    Parse httpx JSONL into a map: host/url -> { title, tech, status_code, redirect info }.
    """
    by_url: dict[str, dict[str, Any]] = {}
    path = Path(httpx_output_path)
    if not path.exists():
        return by_url
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            url = obj.get("url") or obj.get("input") or obj.get("host")
            if not url:
                continue
            # Normalize to host for merging (strip scheme/path if present)
            from urllib.parse import urlparse
            parsed = urlparse(url if url.startswith("http") else f"https://{url}")
            host = parsed.netloc or url.split("/")[0].split(":")[0]
            entry = {
                "url": url,
                "host": host,
                "title": obj.get("title") or "",
                "tech": obj.get("tech") or [],
                "status_code": obj.get("status_code") or 0,
                "location": obj.get("location") or "",
                "redirect_chain": obj.get("redirect_chain") or [],
            }
            if isinstance(entry["tech"], str):
                entry["tech"] = [entry["tech"]]
            # Redirect count and final destination (chain may be list of URLs or dicts)
            chain = entry["redirect_chain"]
            entry["redirect_count"] = len(chain)
            if chain:
                last = chain[-1]
                entry["redirect_destination"] = last.get("url", last) if isinstance(last, dict) else last
            else:
                entry["redirect_destination"] = entry["location"] or url
            if chain and isinstance(chain[0], dict):
                entry["redirect_status"] = " -> ".join(str(s.get("status_code", "")) for s in chain)
            else:
                entry["redirect_status"] = str(len(chain))
            by_url[url] = entry
    return by_url


def _merge_results(
    dns_by_host: dict[str, dict[str, Any]],
    httpx_by_url: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    """
    Merge DNS and httpx data by host. Each result has: host, ips, tech_stack,
    title, redirect_*, and dns (filtered records).
    """
    # Build host -> httpx entry (prefer first URL we see for that host)
    host_to_httpx: dict[str, dict[str, Any]] = {}
    for _url, entry in httpx_by_url.items():
        host = entry["host"]
        if host not in host_to_httpx:
            host_to_httpx[host] = entry
    # All known hosts from DNS + httpx
    all_hosts = set(dns_by_host) | set(host_to_httpx)
    results = []
    for host in sorted(all_hosts):
        dns_rec = dns_by_host.get(host) or {}
        httpx_rec = host_to_httpx.get(host) or {}
        # IPs from DNS (a + aaaa)
        ips = []
        for key in ("a", "aaaa"):
            vals = dns_rec.get(key) or []
            if isinstance(vals, list):
                ips.extend(str(v) for v in vals)
            else:
                ips.append(str(vals))
        result = {
            "host": host,
            "ips": list(dict.fromkeys(ips)),
            "tech_stack": httpx_rec.get("tech") or [],
            "html_title": httpx_rec.get("title") or "",
            "redirect_count": httpx_rec.get("redirect_count", 0),
            "redirect_status": httpx_rec.get("redirect_status", ""),
            "redirect_destination": httpx_rec.get("redirect_destination") or "",
            "dns": {k: v for k, v in dns_rec.items()},
        }
        results.append(result)
    return results


def run_pipeline(hosts_file: str, output_dir: str = ".") -> str:
    """
    Run dnsx -> httpx and save merged results to results.json.
    hosts_file: path to file with one host per line.
    output_dir: directory for intermediate and final output.
    Returns path to results.json.
    """
    path = Path(output_dir)
    path.mkdir(parents=True, exist_ok=True)
    dns_out = path / "dns_output.jsonl"
    httpx_out = path / "httpx_output.jsonl"
    resolved_list = path / "resolved_hosts.txt"

    # Step 1: Run dnsx on input hosts
    _run_dnsx(hosts_file, str(dns_out))

    # Step 2: Get resolved hostnames and run httpx on them
    resolved = _get_resolved_hosts_from_dns(str(dns_out))
    if not resolved:
        resolved = list(open(hosts_file).read().strip().splitlines())
    with open(resolved_list, "w") as f:
        f.write("\n".join(resolved) + "\n")
    _run_httpx(str(resolved_list), str(httpx_out))

    # Step 3: Parse and merge
    dns_by_host = _parse_dns_jsonl(str(dns_out))
    httpx_by_url = _parse_httpx_jsonl(str(httpx_out))
    merged = _merge_results(dns_by_host, httpx_by_url)

    results_path = path / RESULTS_FILE if not os.path.isabs(RESULTS_FILE) else Path(RESULTS_FILE)
    with open(results_path, "w") as f:
        json.dump(merged, f, indent=2)
    return str(results_path)


def main() -> None:
    if len(sys.argv) < 2:
        print("Usage: python main.py <hosts_file> [output_dir]", file=sys.stderr)
        sys.exit(1)
    hosts_file = sys.argv[1]
    output_dir = sys.argv[2] if len(sys.argv) > 2 else "."
    if not Path(hosts_file).exists():
        print(f"Hosts file not found: {hosts_file}", file=sys.stderr)
        sys.exit(1)
    out = run_pipeline(hosts_file, output_dir)
    print(f"Results written to {out}")


if __name__ == "__main__":
    main()
