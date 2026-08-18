"""Reconnaissance tools: port scanning, DNS, whois."""
from __future__ import annotations

from strands import tool

from .runner import run


@tool
def nmap_scan(target: str, options: str = "-sV -T4 --top-ports 1000") -> str:
    """Run an nmap scan against an authorized target.

    Use this for host discovery, port scanning, and service/version detection.
    The target is validated against the engagement scope before running.

    Args:
        target: Host, IP, or CIDR to scan (must be in scope).
        options: nmap flags. Defaults to a fast top-1000 service scan
            ("-sV -T4 --top-ports 1000"). Examples:
            "-sV -sC -p-" full port + default-script scan,
            "-sU --top-ports 50" top UDP ports,
            "-A" aggressive OS/service/traceroute.
    """
    argv = ["nmap", *options.split(), target]
    return run(argv, tool_name="nmap", target=target, timeout=1800)


@tool
def dns_lookup(target: str, record_type: str = "A") -> str:
    """Resolve DNS records for a host using dig.

    Args:
        target: Hostname to resolve (must be in scope).
        record_type: DNS record type (A, AAAA, MX, TXT, NS, CNAME, SOA, ANY).
    """
    argv = ["dig", "+nocmd", target, record_type, "+noall", "+answer"]
    return run(argv, tool_name="dig", target=target, timeout=60)


@tool
def whois_lookup(target: str) -> str:
    """Look up WHOIS registration info for a domain or IP.

    Args:
        target: Domain or IP to query (must be in scope).
    """
    return run(["whois", target], tool_name="whois", target=target, timeout=60)


@tool
def ping_host(target: str, count: int = 4) -> str:
    """Send ICMP echo requests to check if a host is reachable.

    Args:
        target: Host or IP to ping (must be in scope).
        count: Number of packets to send (default 4).
    """
    argv = ["ping", "-c", str(count), target]
    return run(argv, tool_name="ping", target=target, timeout=60)
