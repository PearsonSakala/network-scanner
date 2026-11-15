import argparse
import json
import subprocess
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime

RISKY_SERVICES = {
    "ftp": "FTP sends passwords unencrypted",
    "telnet": "Telnet sends everything unencrypted",
    "mysql": "Database service should not be publicly reachable",
}

EXPECTED = {
    "21": "ftp",
    "22": "ssh",
    "23": "telnet",
    "80": "http",
    "3306": "mysql",
}

SECURITY_HEADERS = {
    "X-Content-Type-Options": "stops browsers guessing file types",
    "X-Frame-Options": "protects against clickjacking",
    "Content-Security-Policy": "limits what scripts and content can load",
}


def run_nmap(args):
    result = subprocess.run(
        ["nmap"] + args + ["-oX", "-"],
        capture_output=True,
        text=True,
    )
    return ET.fromstring(result.stdout)


def discover(targets):
    root = run_nmap(["-sn"] + targets)
    live = []
    for host in root.iter("host"):
        if host.find("status").get("state") == "up":
            live.append(host.find("address").get("addr"))
    return live


def check_web(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as response:
            headers = response.headers
            body = response.read(5000).decode("utf-8", errors="replace")
    except Exception as error:
        return [f"Could not check web server: {error}"]

    issues = []
    server = headers.get("Server")
    if server:
        issues.append(f"Server header reveals: {server}")
    for name, why in SECURITY_HEADERS.items():
        if name not in headers:
            issues.append(f"Missing {name}: {why}")
    if "Directory listing for" in body:
        issues.append("Directory listing is enabled: files may be browsable")
    return issues


def scan_ports(target, ports):
    root = run_nmap(["-sV", "-p", ports, target])
    findings = []
    for port in root.iter("port"):
        if port.find("state").get("state") != "open":
            continue

        number = port.get("portid")
        service = port.find("service")
        name = service.get("name", "unknown")
        product = service.get("product", "unknown")

        notes = []
        if name in RISKY_SERVICES:
            notes.append(f"[!] WARNING: {RISKY_SERVICES[name]}")
        expected = EXPECTED.get(number)
        if expected and name != expected:
            notes.append(f"[?] Port {number} normally runs {expected}, but found {name}")

        web_issues = []
        if name == "http":
            web_issues = check_web(f"http://{target}:{number}")

        findings.append({
            "port": number,
            "service": name,
            "product": product,
            "notes": notes,
            "web_issues": web_issues,
        })
    return findings


def is_loopback(address):
    return address.startswith("127.")


parser = argparse.ArgumentParser(description="Simple network scanner")
parser.add_argument("targets", nargs="+", help="one or more addresses to scan")
parser.add_argument("-p", "--ports", default="21,22,23,80,443,3306,8000,8080",
                    help="comma-separated ports or ranges (default: common ports)")
parser.add_argument("-o", "--output", help="save results to a JSON file")
args = parser.parse_args()

live = discover(args.targets)
print(f"Discovery: {len(live)} live host(s)")

report = {
    "scanned_at": datetime.now().isoformat(timespec="seconds"),
    "ports_checked": args.ports,
    "hosts": {},
}

for host in live:
    print(f"\n=== {host} ===")
    findings = scan_ports(host, args.ports)
    for f in findings:
        f["exposed"] = not is_loopback(host)
    report["hosts"][host] = findings

    if not findings:
        print("  No open ports found")
        continue
    for f in findings:
        print(f"  Port {f['port']}: open - {f['service']} ({f['product']})")
        if f["exposed"]:
            print("     [!] EXPOSED: reachable beyond localhost")
        for note in f["notes"]:
            print(f"     {note}")
        for issue in f["web_issues"]:
            print(f"     [web] {issue}")

if args.output:
    with open(args.output, "w") as file:
        json.dump(report, file, indent=2)
    print(f"\nReport saved to {args.output}")
