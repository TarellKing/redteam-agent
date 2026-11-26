"""Tool registry exposed to the Strands agent."""
from .recon import dns_lookup, nmap_scan, ping_host, whois_lookup
from .shodan import (
    shodan_api_info,
    shodan_host_info,
    shodan_search,
    shodan_search_by_org,
    shodan_search_by_port,
    shodan_search_by_tech,
    shodan_search_vuln,
)
from .web import (
    gobuster_dir,
    http_request,
    nikto_scan,
    sqlmap_test,
    whatweb_fingerprint,
)
from .shell import run_shell
from .screenshot import screenshot_page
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
    # threat intelligence / target discovery
    shodan_search,
    shodan_host_info,
    shodan_search_vuln,
    shodan_search_by_port,
    shodan_search_by_org,
    shodan_search_by_tech,
    shodan_api_info,
    # web
    http_request,
    whatweb_fingerprint,
    gobuster_dir,
    nikto_scan,
    sqlmap_test,
    # general
    run_shell,
    # evidence capture
    screenshot_page,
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
