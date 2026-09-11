"""Shodan reconnaissance: target discovery for authorized testing.

Shodan provides access to scan data from devices exposed to the internet:
- Web servers, SSH services, databases, APIs
- Service banners and versions
- Open ports and protocols
- Vulnerabilities and misconfigurations
- Geographic and organization data

Use these tools to find targets within your authorized scope:
search by organization/domain, technology stack, exposed services, or known vulns.
"""
from __future__ import annotations

import json
import os
from typing import Any

from strands import tool


def get_shodan_api() -> Any:
    """Get initialized Shodan API client."""
    import shodan

    api_key = os.getenv("shodan_key")
    if not api_key:
        raise ValueError("shodan_key not found in environment")
    return shodan.Shodan(api_key)


@tool
def shodan_search(query: str, limit: int = 10, sort_by: str = "relevance") -> str:
    """Search Shodan for exposed devices/services matching a query.

    Use this for approved reconnaissance of your own infrastructure or
    authorized targets. Common search queries:

    Organization/Domain:
    - 'org:CompanyName' (find all devices for a company)
    - 'domain:example.com' (find all IPs for a domain)

    Technology/Service:
    - 'product:Apache' or 'product:nginx'
    - 'http.favicon.hash:hash_value'
    - 'service:ssh,http,mysql'

    Vulnerability/Exposure:
    - 'vuln:CVE-2024-XXXX'
    - 'title:admin' (web pages with 'admin' in title)
    - 'default-password' (devices with defaults)

    Geographic/Infrastructure:
    - 'country:US'
    - 'port:22' (SSH)
    - 'port:3306' (MySQL)
    - 'port:5432' (PostgreSQL)
    - 'port:6379' (Redis)

    Args:
        query: Shodan search query (e.g. 'org:MyCompany port:443')
        limit: Number of results to return (1-100, API-limited by account)
        sort_by: Sort results by 'relevance' or 'date'

    Returns:
        JSON with matched hosts: IP, port, service, banner, vulnerabilities
    """
    try:
        api = get_shodan_api()
        results = api.search(query, limit=limit, sort=sort_by)

        hosts = []
        for host in results.get("matches", []):
            hosts.append({
                "ip": host.get("ip_str"),
                "port": host.get("port"),
                "organization": host.get("org", "N/A"),
                "country": host.get("country_code", "N/A"),
                "service": host.get("_shodan", {}).get("module", "unknown"),
                "banner": host.get("data", ""),
                "hostnames": host.get("hostnames", []),
                "timestamps": host.get("timestamp"),
                "vulns": host.get("vulns", []),
            })

        return json.dumps({
            "query": query,
            "total_found": results.get("total", 0),
            "results_returned": len(hosts),
            "hosts": hosts,
        }, indent=2, default=str)

    except Exception as e:
        return f"Error searching Shodan: {str(e)}"


@tool
def shodan_host_info(ip: str) -> str:
    """Get detailed Shodan data for a specific IP address.

    Returns all known services, ports, vulnerabilities, and metadata
    for a target IP.

    Args:
        ip: Target IP address to look up

    Returns:
        JSON with all services, open ports, vulnerabilities, history
    """
    try:
        api = get_shodan_api()
        host = api.host(ip)

        return json.dumps({
            "ip": host.get("ip_str"),
            "organization": host.get("org", "N/A"),
            "country": host.get("country_name", "N/A"),
            "city": host.get("city", "N/A"),
            "latitude": host.get("latitude"),
            "longitude": host.get("longitude"),
            "ports": host.get("ports", []),
            "hostnames": host.get("hostnames", []),
            "asn": host.get("asn"),
            "services": [
                {
                    "port": service.get("port"),
                    "service": service.get("_shodan", {}).get("module", "unknown"),
                    "banner": service.get("data", ""),
                    "vulns": service.get("vulns", []),
                    "timestamp": service.get("timestamp"),
                }
                for service in host.get("data", [])
            ],
            "total_services": len(host.get("data", [])),
        }, indent=2, default=str)

    except Exception as e:
        return f"Error fetching host info from Shodan: {str(e)}"


@tool
def shodan_search_vuln(cve: str, limit: int = 20) -> str:
    """Search Shodan for hosts vulnerable to a specific CVE.

    Find all internet-exposed devices running software with a known
    vulnerability. Useful for approved security assessments.

    Args:
        cve: CVE ID (e.g. 'CVE-2024-1234')
        limit: Number of results to return

    Returns:
        JSON with vulnerable hosts, their locations, and service details
    """
    try:
        api = get_shodan_api()
        query = f"vuln:{cve}"
        results = api.search(query, limit=limit)

        vuln_hosts = []
        for host in results.get("matches", []):
            vuln_hosts.append({
                "ip": host.get("ip_str"),
                "port": host.get("port"),
                "organization": host.get("org", "N/A"),
                "country": host.get("country_code", "N/A"),
                "service": host.get("_shodan", {}).get("module", "unknown"),
                "banner": host.get("data", "")[:200],  # truncate banner
                "vulns": host.get("vulns", []),
            })

        return json.dumps({
            "cve": cve,
            "vulnerable_hosts_found": results.get("total", 0),
            "hosts": vuln_hosts[:limit],
        }, indent=2, default=str)

    except Exception as e:
        return f"Error searching for CVE: {str(e)}"


@tool
def shodan_search_by_port(port: int, limit: int = 20) -> str:
    """Search Shodan for hosts with a specific port open.

    Find all exposed services on a particular port (SSH, RDP, databases, etc).

    Common ports:
    - 22: SSH
    - 80, 443: HTTP/HTTPS
    - 3306: MySQL
    - 5432: PostgreSQL
    - 6379: Redis
    - 3389: RDP
    - 445: SMB
    - 27017: MongoDB

    Args:
        port: Port number to search (1-65535)
        limit: Number of results to return

    Returns:
        JSON with hosts exposing the service on that port
    """
    try:
        api = get_shodan_api()
        results = api.search(f"port:{port}", limit=limit)

        exposed_hosts = []
        for host in results.get("matches", []):
            exposed_hosts.append({
                "ip": host.get("ip_str"),
                "port": host.get("port"),
                "organization": host.get("org", "N/A"),
                "country": host.get("country_code", "N/A"),
                "service": host.get("_shodan", {}).get("module", "unknown"),
                "banner": host.get("data", "")[:150],
            })

        return json.dumps({
            "port": port,
            "total_exposed": results.get("total", 0),
            "hosts_sampled": exposed_hosts[:limit],
        }, indent=2, default=str)

    except Exception as e:
        return f"Error searching by port: {str(e)}"


@tool
def shodan_search_by_org(org_name: str, limit: int = 20) -> str:
    """Search Shodan for all exposed devices under an organization.

    Useful for authorized security assessments of your own organization
    or authorized targets. Returns all internet-exposed services.

    Args:
        org_name: Organization name (e.g. 'Microsoft', 'Google')
        limit: Number of results to return

    Returns:
        JSON with all exposed services under that organization
    """
    try:
        api = get_shodan_api()
        results = api.search(f"org:{org_name}", limit=limit)

        assets = []
        for host in results.get("matches", []):
            assets.append({
                "ip": host.get("ip_str"),
                "port": host.get("port"),
                "hostnames": host.get("hostnames", []),
                "service": host.get("_shodan", {}).get("module", "unknown"),
                "banner": host.get("data", "")[:200],
                "country": host.get("country_code", "N/A"),
                "vulns": host.get("vulns", []),
            })

        return json.dumps({
            "organization": org_name,
            "total_exposed_services": results.get("total", 0),
            "services_returned": assets[:limit],
        }, indent=2, default=str)

    except Exception as e:
        return f"Error searching organization: {str(e)}"


@tool
def shodan_search_by_tech(technology: str, limit: int = 20) -> str:
    """Search Shodan for hosts running specific technology/product.

    Find all exposed instances of a particular software, product, or stack.
    Useful for finding infrastructure running a specific version.

    Examples:
    - 'product:Apache' or 'product:nginx'
    - 'product:OpenSSH/7.4'
    - 'product:MySQL/5.7.30'
    - 'product:Jenkins'

    Args:
        technology: Product/technology query (e.g. 'nginx', 'Apache/2.4')
        limit: Number of results to return

    Returns:
        JSON with hosts running that technology
    """
    try:
        api = get_shodan_api()
        results = api.search(f"product:{technology}", limit=limit)

        tech_hosts = []
        for host in results.get("matches", []):
            tech_hosts.append({
                "ip": host.get("ip_str"),
                "port": host.get("port"),
                "organization": host.get("org", "N/A"),
                "country": host.get("country_code", "N/A"),
                "service": host.get("_shodan", {}).get("module", "unknown"),
                "banner": host.get("data", "")[:200],
                "hostnames": host.get("hostnames", []),
            })

        return json.dumps({
            "technology": technology,
            "total_found": results.get("total", 0),
            "hosts": tech_hosts[:limit],
        }, indent=2, default=str)

    except Exception as e:
        return f"Error searching by technology: {str(e)}"


@tool
def shodan_api_info() -> str:
    """Get your Shodan API account info (credits, plan, search limits).

    Returns your API quota and usage to understand your search capabilities.

    Returns:
        JSON with API plan, credits, and search history info
    """
    try:
        api = get_shodan_api()
        info = api.info()

        return json.dumps({
            "query_credits": info.get("query_credits"),
            "scan_credits": info.get("scan_credits"),
            "telnet": info.get("telnet"),
            "plan": info.get("plan"),
            "usage": {
                "ip": info.get("ip", "N/A"),
                "queries_used": info.get("query_credits"),
            }
        }, indent=2, default=str)

    except Exception as e:
        return f"Error fetching API info: {str(e)}"
