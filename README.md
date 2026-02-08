# Unified Security Scanner (dnsx + httpx + Streamlit)

Runs [ProjectDiscovery dnsx](https://github.com/projectdiscovery/dnsx) and [httpx](https://github.com/projectdiscovery/httpx) in a single pipeline and visualizes results in a Streamlit dashboard.

## Requirements

- **Local:** Python 3.9+, Go 1.24+ with `dnsx` and `httpx` installed (`go install`), or
- **Docker:** use the provided Dockerfile and docker-compose.

## Quick Start (Docker)

1. **Create a hosts file** (one host per line):

   ```bash
   echo "example.com" > data/hosts.txt
   ```

2. **Run the scanner** (writes `data/results.json`):

   ```bash
   docker compose --profile run up scanner
   ```

3. **Run the dashboard** (http://localhost:8501):

   ```bash
   docker compose --profile dashboard up dashboard
   ```

Open the dashboard, point it at `data/results.json` (or upload the file), and use the graph and tech/title table.

## Local Usage

- **Scanner:** `python main.py <hosts_file> [output_dir]`  
  Output: `results.json` (and intermediate `dns_output.jsonl`, `httpx_output.jsonl` in `output_dir`).
- **Dashboard:** `streamlit run dashboard.py`  
  Set `RESULTS_FILE` to the path of your `results.json` if needed.

## What It Does

1. **main.py** runs `dnsx` on the host list (DNS recon), then `httpx` on the resolved hostnames (title, tech, status, redirects).
2. **Data:** IPs, tech stack, HTML title, redirect count/status/destination, DNS records. TXT/SOA/MX records containing `google`, `microsoft`, `amazonses`, `outlook`, `awsdns` are filtered out.
3. **dashboard.py** reads `results.json`, shows an interactive graph (host → IP, host → redirect) and a searchable table of tech and titles.

## Binary Paths (Docker)

Binaries are installed with `go install` into `$GOPATH/bin` (`/go/bin`). The Dockerfile adds this to `PATH`, so `main.py` can call `dnsx` and `httpx` by name. Override with env: `DNSX_BIN`, `HTTPX_BIN`.
