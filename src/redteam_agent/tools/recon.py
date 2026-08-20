"""Reconnaissance tools: port scanning, DNS, whois."""
from __future__ import annotations

from strands import tool

from .runner import run


@tool
def nmap_scan(target: str, options: str = "-sV -T4 --top-ports 20") -> str:
    """Run an nmap scan against an authorized target.

    Start LIGHT. The default is a fast service scan of the ~top 20 ports, which
    catches most common services (http, ssh, ftp, smb, rdp, db, etc.) for a
    fraction of the time and tokens of a full scan. Only escalate when the
    light pass is thin or your objective needs a service you haven't found yet.
    The target is validated against the engagement scope before running.

    Args:
        target: Host, IP, or CIDR to scan (must be in scope).
        options: nmap flags. Default "-sV -T4 --top-ports 20" (fast first pass).
            Escalate only as needed:
            "-sV -T4 --top-ports 100" wider common ports,
            "-sV -sC -p-" full 65535-port + default-script scan (slow — use
                when you have a foothold hypothesis, not by reflex),
            "-sU --top-ports 20" top UDP ports,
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
