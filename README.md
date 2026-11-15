# Network and Web Server Scanner

A Python tool that automates network discovery and basic security checks,
built on Nmap and run on Kali Linux (WSL2).

## What it does

1. **Discovery:** finds which addresses are live (`nmap -sn`)
2. **Port scanning:** finds open ports and identifies the service on each (`nmap -sV`)
3. **Flagging:** marks risky services, services on unexpected ports,
   and ports reachable beyond localhost
4. **Web checks:** for HTTP services, checks for a revealing Server header,
   missing security headers, and directory listing
5. **Reporting:** saves results as JSON; `compare.py` shows what changed between two scans

## Usage

    python3 scanner.py 127.0.0.1 -o reports/scan1.json
    python3 scanner.py 127.0.0.1 192.168.1.10 -p 80,8080
    python3 compare.py reports/scan1.json reports/scan2.json

## Testing environment

Tested against local Python HTTP servers I started myself, bound to
different addresses to compare localhost-only and exposed configurations.
Only scan systems you own or have permission to test.

## Limitations

- Handles HTTP only (no HTTPS)
- Directory listing check matches Python's page text, so it can miss other servers
- "Exposed" means the scanned address is not loopback; it does not inspect firewalls
- Does not check for application vulnerabilities such as SQL injection or XSS


