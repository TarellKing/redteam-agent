"""Web application testing tools."""
from __future__ import annotations

from strands import tool

from .runner import run

# A small built-in wordlist ships in the image; SecLists can be mounted at
# /usr/share/seclists for bigger runs.
DEFAULT_WORDLIST = "/usr/share/wordlists/dirb/common.txt"


@tool
def http_request(url: str, method: str = "GET", extra_curl_args: str = "-i -s") -> str:
    """Make an HTTP request with curl and return the response.

    Good for grabbing headers, checking a specific endpoint, or sending a
    crafted request. The URL's host is validated against scope.

    Args:
        url: Full URL (host must be in scope).
        method: HTTP method (GET, POST, etc.).
        extra_curl_args: Additional curl flags. Default "-i -s" shows response
            headers silently. Add e.g. "-d 'a=1' -H 'Content-Type: ...'".
    """
    argv = ["curl", "-X", method, *extra_curl_args.split(), url]
    return run(argv, tool_name="curl", target=url, timeout=120)


@tool
def whatweb_fingerprint(url: str) -> str:
    """Fingerprint the technologies a website runs (server, CMS, frameworks).

    Args:
        url: Target URL (host must be in scope).
    """
    return run(["whatweb", "-a", "3", url], tool_name="whatweb", target=url, timeout=180)


@tool
def gobuster_dir(url: str, wordlist: str = DEFAULT_WORDLIST,
                 extensions: str = "", extra: str = "") -> str:
    """Brute-force directories/files on a web server with gobuster.

    Args:
        url: Base URL to enumerate (host must be in scope).
        wordlist: Path to a wordlist. Defaults to dirb's common.txt. Mount
            SecLists and pass e.g. "/usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt".
        extensions: Comma-separated extensions to append, e.g. "php,txt,html".
        extra: Extra gobuster flags, e.g. "-t 50 -k -s 200,204,301,302".
    """
    argv = ["gobuster", "dir", "-u", url, "-w", wordlist, "-q"]
    if extensions:
        argv += ["-x", extensions]
    if extra:
        argv += extra.split()
    return run(argv, tool_name="gobuster", target=url, timeout=1200)


@tool
def nikto_scan(url: str, extra: str = "") -> str:
    """Scan a web server for known vulnerabilities and misconfigurations with nikto.

    Args:
        url: Target URL (host must be in scope).
        extra: Extra nikto flags, e.g. "-Tuning 1234abc".
    """
    argv = ["nikto", "-h", url]
    if extra:
        argv += extra.split()
    return run(argv, tool_name="nikto", target=url, timeout=1800)


@tool
def sqlmap_test(url: str, extra: str = "--batch --level 1 --risk 1") -> str:
    """Test a URL/parameter for SQL injection with sqlmap.

    Point it at a URL containing an injectable parameter (e.g.
    "http://host/item?id=1"). The host is validated against scope.

    Args:
        url: Target URL, ideally with a parameter (host must be in scope).
        extra: sqlmap flags. Default "--batch --level 1 --risk 1" runs
            non-interactively at low intensity. Add e.g.
            "--data 'user=1&pass=2'", "--dbs", "--tables".
    """
    argv = ["sqlmap", "-u", url, *extra.split()]
    return run(argv, tool_name="sqlmap", target=url, timeout=1800)
