"""Tool registry exposed to the Strands agent."""
from .recon import dns_lookup, nmap_scan, ping_host, whois_lookup
from .web import (
    gobuster_dir,
    http_request,
    nikto_scan,
    sqlmap_test,
    whatweb_fingerprint,
)
from .shell import run_shell
from .notes import list_findings, record_finding
from .c2 import (
    c2_beacons,
    c2_exfil_test,
    c2_generate_beacon,
    c2_start_listener,
    c2_stop_listener,
    c2_task_beacon,
)

ALL_TOOLS = [
    # recon
    nmap_scan,
    dns_lookup,
    whois_lookup,
    ping_host,
    # web
    http_request,
    whatweb_fingerprint,
    gobuster_dir,
    nikto_scan,
    sqlmap_test,
    # general
    run_shell,
    # c2 / comms / exfil (authorized post-exploitation)
    c2_start_listener,
    c2_generate_beacon,
    c2_beacons,
    c2_task_beacon,
    c2_exfil_test,
    c2_stop_listener,
    # reporting
    record_finding,
    list_findings,
]

__all__ = ["ALL_TOOLS"]
