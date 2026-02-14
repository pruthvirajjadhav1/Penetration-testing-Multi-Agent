"""
Penetration testing tool wrappers.
Core: nmap, Nikto, openssl, dig/nslookup, whois.
Web: HTTP headers, nuclei, gobuster.
Deep app-level: sqlmap (SQLi), dalfox (XSS), OWASP ZAP.
"""
from .nmap_tool import run_nmap_scan
from .nikto_tool import run_nikto_scan
from .ssl_tool import run_ssl_check
from .recon_tools import run_dns_lookup, run_whois_lookup
from .http_headers_tool import run_http_headers_check
from .nuclei_tool import run_nuclei_scan
from .gobuster_tool import run_gobuster_dir
from .sqlmap_tool import run_sqlmap_scan
from .dalfox_tool import run_dalfox_scan
from .zap_tool import run_zap_baseline
from .ffuf_tool import run_ffuf_param

__all__ = [
    "run_nmap_scan",
    "run_nikto_scan",
    "run_ssl_check",
    "run_dns_lookup",
    "run_whois_lookup",
    "run_http_headers_check",
    "run_nuclei_scan",
    "run_gobuster_dir",
    "run_sqlmap_scan",
    "run_dalfox_scan",
    "run_zap_baseline",
    "run_ffuf_param",
]
