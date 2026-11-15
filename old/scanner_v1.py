import json
from datetime import datetime
import argparse
import subprocess
import xml.etree.ElementTree as ET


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


def scan_ports(target):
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

        findings.append({"port": number, "service": name, "product": product, "notes": notes})
    return findings


def is_loopback(address):
    return address.startswith("127.")


parser = argparse.ArgumentParser(description="Simple network scanner")
parser.add_argument("targets", nargs="+", help="one or more addresses to scan")
parser.add_argument("-p", "--ports", default="21,22,23,80,443,3306,8000,8080",
                    help="comma-separated ports or ranges (default: common ports)")
parser.add_argument("-o", "--output", help="save results to a JSON file")
args = parser.parse_args()
ports = args.ports

live = discover(args.targets)
print(f"Discovery: {len(live)} live host(s)")

report = {
    "scanned_at": datetime.now().isoformat(timespec="seconds"),
    "ports_checked": ports,
    "hosts": {},
}

for host in live:
    print(f"\n=== {host} ===")
    findings = scan_ports(host)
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

if args.output:
    with open(args.output, "w") as file:
        json.dump(report, file, indent=2)
    print(f"\nReport saved to {args.output}")
