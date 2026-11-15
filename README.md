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


## What I learned

- Nmap first labeled port 8000 as `http-alt` from a lookup table, then identified `SimpleHTTPServer 0.6` once it probed the service. My scanner flags services by what is detected, not by port number.
- The same web server on port 8080 was invisible from two addresses when bound to `127.0.0.1`, and visible on all three when started without `--bind`. Nothing in the code changed, only the binding.
- Nmap's version detection showed up in my test server's logs, which showed me that scans leave visible footprints for defenders.
- My first comparison script reported a port as closed when I had simply not scanned that address. The fixed version only compares hosts both scans covered and says what it skipped.
- Splitting the tool into discovery, port scanning, web checks, and comparison kept each piece simple, and the pieces share data through a list of live hosts and a JSON report.
- Limits: the `exposed` flag only checks whether the scanned address is loopback, and the directory-listing check matches one server's wording.
