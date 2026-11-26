# Shodan Integration Guide

Your red-team agent now includes **Shodan API integration** for approved threat intelligence and vulnerability research.

## API Status
- **Plan**: Dev (100 query credits, 100 scan credits)
- **Status**: ✓ Connected and authenticated

## What Shodan Provides

Shodan maintains an index of **2+ billion internet-exposed devices** and provides:

- **Service Discovery**: Find any exposed port/service globally
- **Vulnerability Mapping**: Locate devices vulnerable to specific CVEs
- **Geolocation Data**: Country, city, coordinates, ASN
- **Version Detection**: Exact software versions running
- **Misconfig Detection**: Default credentials, exposed admin panels, etc.

## Available Tools

### 1. `shodan_search(query, limit=10, sort_by="relevance")`
**General-purpose search for any devices matching a query.**

```python
# Search by organization
shodan_search("org:YourCompany")

# Search by technology
shodan_search("product:Apache")

# Search by vulnerability
shodan_search("vuln:CVE-2024-1234")

# Complex queries
shodan_search("product:nginx country:US port:443")
```

**Returns**: IPs, ports, services, banners, vulnerabilities

---

### 2. `shodan_host_info(ip)`
**Get comprehensive data about a specific IP address.**

```python
shodan_host_info("1.2.3.4")
```

**Returns**: All ports, services, vulnerabilities, organization, location, ASN

---

### 3. `shodan_search_vuln(cve, limit=20)`
**Find all hosts vulnerable to a specific CVE.**

```python
# Find systems vulnerable to Log4Shell
shodan_search_vuln("CVE-2021-44228")

# Find systems vulnerable to specific vulnerability
shodan_search_vuln("CVE-2024-1234")
```

**Returns**: All vulnerable hosts with location, service, banner

---

### 4. `shodan_search_by_port(port, limit=20)`
**Discover all exposed services on a specific port.**

```python
# Find all exposed SSH servers
shodan_search_by_port(22)

# Find all exposed MySQL databases
shodan_search_by_port(3306)

# Find all exposed MongoDB (often no auth)
shodan_search_by_port(27017)

# Common ports:
# 22 - SSH
# 80, 443 - HTTP/HTTPS
# 3306 - MySQL
# 5432 - PostgreSQL
# 6379 - Redis
# 27017 - MongoDB
# 3389 - RDP
# 445 - SMB
```

**Returns**: List of IPs with that port open, organization, location

---

### 5. `shodan_search_by_org(org_name, limit=20)`
**Find all exposed services for a specific organization.**

```python
# Find your organization's exposure
shodan_search_by_org("YourCompanyName")

# Find exposed infrastructure
shodan_search_by_org("TechStartup Inc")
```

**Returns**: All exposed IPs/services under that organization, with vulnerabilities

---

### 6. `shodan_search_by_tech(technology, limit=20)`
**Find all hosts running specific technology/product.**

```python
# Find all instances of specific product
shodan_search_by_tech("Jenkins")
shodan_search_by_tech("Apache/2.4.41")
shodan_search_by_tech("OpenSSH/7.4p1")

# Find specific CMS
shodan_search_by_tech("Wordpress")
shodan_search_by_tech("Drupal")
```

**Returns**: All hosts running that technology with versions, locations

---

### 7. `shodan_api_info()`
**Check your API quota and usage.**

```python
shodan_api_info()
```

**Returns**: Query credits, scan credits, plan information

---

## Real-World Vulnerability Research Workflows

### Workflow 1: Find Your Organization's Exposure
```
1. shodan_search_by_org("YourCompanyName")
   → Discover all exposed services

2. For each exposed IP:
   shodan_host_info(ip)
   → Get detailed port/service information

3. Review vulnerabilities and misconfigurations
   → Prioritize what needs remediation
```

### Workflow 2: Research a Specific CVE
```
1. shodan_search_vuln("CVE-2024-XXXX")
   → Find all vulnerable systems worldwide

2. Filter by geography/org:
   shodan_search("vuln:CVE-2024-XXXX country:US")
   → Understand affected infrastructure

3. For each vulnerable host:
   shodan_host_info(ip)
   → Verify vulnerability, get service details
```

### Workflow 3: Discover Unpatched Services
```
1. shodan_search_by_tech("Apache/2.2.15")
   → Find outdated versions with known CVEs

2. shodan_search_by_port(3306)
   → Find exposed MySQL databases

3. Combine queries:
   shodan_search("product:MySQL port:3306 country:US")
   → Find exposed databases in specific region
```

### Workflow 4: Exposed Database Discovery
```
# MongoDB without authentication
shodan_search_by_port(27017)

# MySQL exposed
shodan_search_by_port(3306)

# PostgreSQL exposed
shodan_search_by_port(5432)

# Redis exposed (often no auth)
shodan_search_by_port(6379)
```

### Workflow 5: Admin Panel Discovery
```
shodan_search("http.title:admin country:US")
shodan_search("http.title:\"administration\" port:80")
shodan_search("title:wordpress admin")
```

---

## Search Query Syntax

### Organization & Domain
```
org:CompanyName              # All services for org
domain:example.com           # All IPs for domain
org:"Company Inc"            # Quoted names with spaces
```

### Technology & Product
```
product:Apache              # Any Apache version
product:Apache/2.4.41       # Specific version
product:nginx
product:Jenkins
http.title:admin            # Web pages with "admin"
```

### Vulnerability
```
vuln:CVE-2024-1234         # Specific CVE
vuln:CVE-2021-44228        # Log4Shell
product:wordpress vulnerable
```

### Port & Service
```
port:22                     # SSH
port:80                     # HTTP
port:443                    # HTTPS
port:3306                   # MySQL
port:5432                   # PostgreSQL
port:27017                  # MongoDB
port:6379                   # Redis
port:3389                   # RDP
port:445                    # SMB
```

### Geography
```
country:US                  # United States
country:GB                  # United Kingdom
city:"New York"
country:US port:443         # US HTTPS servers
```

### Complex Queries
```
product:Apache port:80 country:US
org:TechCompany product:Jenkins
product:nginx country:US vuln:CVE-2024-1234
port:3306 country:US -password
```

---

## Approved Use Cases

✓ **DO** Use Shodan for:
- Assessing your own organization's exposure
- Authorized penetration testing engagements
- Vulnerability research and validation
- Understanding your external-facing infrastructure
- Incident response investigation
- Security research and CTF challenges
- Threat intelligence on authorized targets

✗ **DON'T** Use Shodan for:
- Scanning unauthorized third-party infrastructure
- Preparing attacks on systems you don't own
- Credential harvesting
- Mass exploitation attempts
- Bypassing security controls without authorization

---

## Integration with Red-Team Agent

These tools are now integrated into your Strands-powered agent. Use them in conversations:

```
Agent: "Search for all exposed Jenkins instances in our organization"
→ Uses shodan_search_by_org() + filtering

Agent: "Find systems vulnerable to Log4Shell"
→ Uses shodan_search_vuln("CVE-2021-44228")

Agent: "What exposed databases do we have?"
→ Uses shodan_search_by_port(3306) + shodan_search_by_port(5432)
```

---

## Tips & Optimization

1. **Start Broad, Then Narrow**
   - Begin with org/domain search
   - Filter results by port, country, technology
   - Use host info for deep dives

2. **Combine with Other Tools**
   - Use Shodan to find targets
   - Use nmap_scan to verify findings
   - Use web tools (nikto, gobuster) for HTTP analysis
   - Use sqlmap to test SQL injection

3. **Track API Usage**
   - Call shodan_api_info() to check credits
   - Dev plan: 100 queries, 1 query per search
   - Narrow searches to conserve credits

4. **Save Findings**
   - Use record_finding() to log discovered vulnerabilities
   - Use list_findings() to review your assessment

---

## Examples

### Find Your Organization's Exposure
```
tool: shodan_search_by_org
input: {"org_name": "YourCompanyName", "limit": 50}
```

### Find CVE-2024-1234 Vulnerable Systems
```
tool: shodan_search_vuln
input: {"cve": "CVE-2024-1234", "limit": 20}
```

### Discover All Exposed SSH
```
tool: shodan_search_by_port
input: {"port": 22, "limit": 50}
```

### Deep-dive on an IP
```
tool: shodan_host_info
input: {"ip": "1.2.3.4"}
```

---

## Resources

- **Shodan**: https://shodan.io
- **Shodan Docs**: https://shodan.readthedocs.io
- **Search Help**: https://help.shodan.io/the-basics/search-query-fundamentals
