# Multi-Agent Penetration Testing System

A multi-agent system that coordinates **reconnaissance**, **vulnerability scanning**, and **report generation** so you can run authorized penetration tests and produce vulnerability reports for the respective company.

## ⚠️ Legal and Ethical Notice

**Use this system only on systems you are explicitly authorized to test.** Unauthorized access to computer systems is illegal. You are responsible for:

- Obtaining written authorization (e.g. scope letter, contract) before testing any target
- Limiting tests to in-scope targets and ports only
- Reporting findings responsibly to the client company

This tool does **not** perform exploitation or destructive actions; it runs reconnaissance and vulnerability scans and produces reports. You must have proper authorization before running it against any target.

---

## Architecture

| Agent | Role | Tools |
|-------|------|--------|
| **Recon** | Discovers open ports, services, DNS | `nmap`, `dig`/`nslookup`, `whois` |
| **Scanner** | Runs vuln scans based on recon | `nikto`, `openssl`, `curl` (headers), `nuclei`, `gobuster` |
| **Reporter** | Turns findings into a structured report | LLM-generated markdown + JSON |

An **Orchestrator** runs the pipeline: **Recon → Scanner → Reporter**, then saves reports to disk.

---

## Tools used (penetration testing)

| Tool | Purpose | Install |
|------|---------|--------|
| **nmap** | Port scanning, service/version detection | [nmap.org](https://nmap.org/) |
| **Nikto** | Web server vulnerability scanning | [cirt.net/Nikto2](https://cirt.net/Nikto2) |
| **openssl** | SSL/TLS certificate and protocol checks | Usually pre-installed |
| **dig** / **nslookup** / **whois** | DNS and WHOIS | Usually pre-installed |
| **curl** | HTTP security headers check | Usually pre-installed |
| **nuclei** | Template-based vuln scan (CVE, XSS, SQLi, IDOR, RCE, LFI, SSTI, CSRF, etc.) | [projectdiscovery/nuclei](https://github.com/projectdiscovery/nuclei) |
| **gobuster** | Directory enumeration | [OJ/gobuster](https://github.com/OJ/gobuster) |
| **sqlmap** | **SQL injection (SQLi)** testing | [sqlmapproject/sqlmap](https://github.com/sqlmapproject/sqlmap) or `brew install sqlmap` |
| **dalfox** | **XSS** (Cross-Site Scripting) scanning | [hahwul/dalfox](https://github.com/hahwul/dalfox) or `brew install dalfox` |
| **OWASP ZAP** | Full app scan (XSS, SQLi, CSRF, OWASP Top 10) | [zaproxy.org](https://www.zaproxy.org/). macOS: `brew install --cask owasp-zap` (uses `/Applications/ZAP.app`). |

**Auto-install:** The program can install missing tools automatically when you run a pentest (or when you run `install-tools`):

- **nuclei** and **gobuster**: downloaded from GitHub releases into `~/.local/share/hacking-agent/bin`. No admin rights needed.
- **nmap, nikto, openssl, curl, dig, whois, sqlmap, dalfox, zaproxy**: installed via the system package manager (Homebrew on macOS, `apt` on Debian/Ubuntu where available). On Linux, `sudo` may be required for `apt`.

To disable auto-install, use `--no-install-tools`. To only install/update tools without running a scan:  
`python run_pentest.py install-tools`

Set `HACKING_AGENT_TOOLS_DIR` to use a different directory for downloaded binaries (e.g. your project folder).

---

## Requirements

- **Python 3.11+**
- **OpenAI API key** (or OpenAI-compatible API) for the LLM agents
- **External tools** (see table above): install for full coverage; `openssl`, `curl`, `dig`/`nslookup`, `whois` are often already installed

---

## Setup

**You must use a virtual environment** on macOS (Homebrew Python) and many Linux setups—otherwise you’ll see `externally-managed-environment` when running `pip install`.

1. **Clone and enter the project**
   ```bash
   cd "Hacking Agent"
   ```

2. **Create a virtual environment and install dependencies**
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate   # Windows: .venv\Scripts\activate
   pip install -e .
   ```
   After `source .venv/bin/activate`, your prompt usually shows `(.venv)` and `pip`/`python` use the venv. **Always activate the venv** before `pip install` or running the app.

   One-liner (from project root):
   ```bash
   python3 -m venv .venv && source .venv/bin/activate && pip install -e .
   ```

3. **Configure environment**
   ```bash
   cp .env.example .env
   # Edit .env and set OPENAI_API_KEY=sk-...
   # Optionally set OPENAI_BASE_URL and OPENAI_MODEL
   ```

4. **Targets:** Use CLI targets (below) or a scope file (see Scope file format).

---

## Quick start (fix "pydantic" or "externally-managed-environment" + run a demo)

If you see `ModuleNotFoundError: No module named 'pydantic'` or `error: externally-managed-environment` when running `pip install`, use a virtual environment and install inside it:

```bash
cd "Hacking Agent"
python3 -m venv .venv
source .venv/bin/activate   # you should see (.venv) in your prompt
pip install -e .
```

Then set your OpenAI API key in `.env` and run a **demo** against public pentest sandbox targets (scanning is explicitly allowed by the operators):

```bash
# Install/update tools (optional; also runs automatically before a pentest)
python3 run_pentest.py install-tools

# Run demo against scanme.nmap.org and testphp.vulnweb.com
python3 run_pentest.py --demo
```

Reports are written to `reports/vulnerability_report.md` and `reports/vulnerability_report.json`. Demo targets:

- **scanme.nmap.org** – Nmap’s official “please scan us” target
- **testphp.vulnweb.com** – Acunetix/OWASP intentionally vulnerable test site (web vulns)

---

## Usage (CLI targets recommended)

**One or more targets via `--target` (repeat for multiple):**
```bash
python run_pentest.py --target example.com --target 192.168.1.1 --company "Acme Corp" --contact security@acme.com --report-dir reports
```

**Targets from a file (one host or IP per line; lines starting with `#` are comments):**
```bash
python run_pentest.py --targets-file targets.txt --company "Acme" --contact security@acme.com
```

**Demo run (public sandbox – no authorization needed):**
```bash
python3 run_pentest.py --demo
```

**Combine `--target` and `--targets-file`:**
```bash
python run_pentest.py --target example.com --targets-file more_targets.txt --report-dir reports
```

**Using a scope file instead of CLI targets:**
```bash
python run_pentest.py --scope config/scope.json --report-dir reports
```

**Output:**
- `reports/vulnerability_report.md` – human-readable report for the company
- `reports/vulnerability_report.json` – structured data (targets, summary, report text)

---

## Scope file format

```json
{
  "targets": ["example.com", "192.168.1.100"],
  "allowed_ports": null,
  "company_name": "Acme Corp",
  "contact_email": "security@acme.com",
  "authorization_notes": "Authorized via contract #X on YYYY-MM-DD"
}
```

- **targets** (required): list of hostnames or IPs you are allowed to test.
- **allowed_ports**: if set, only these ports are in scope; `null` means all ports.
- **company_name** / **contact_email** / **authorization_notes**: used in the report and for your records.

---

## Extending the system

- **New tools:** Add wrappers in `tools/` (reuse `ensure_authorized` and `run_cmd` from `tools/base.py`), then expose them to the appropriate agent in `agents/recon_agent.py` or `agents/scanner_agent.py`.
- **New agents:** Add an agent in `agents/` and call it from `agents/orchestrator.py`.
- **Different LLM:** Set `OPENAI_BASE_URL` and `OPENAI_MODEL` in `.env` to point to another OpenAI-compatible API.

---

## License

Use at your own risk. Ensure you have proper authorization before testing any system.
