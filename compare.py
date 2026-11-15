import argparse
import json

parser = argparse.ArgumentParser(description="Compare two scan reports")
parser.add_argument("before", help="the older report (JSON)")
parser.add_argument("after", help="the newer report (JSON)")
args = parser.parse_args()


def load(path):
    with open(path) as file:
        return json.load(file)


def open_ports(report, hosts):
    return {
        (host, f["port"])
        for host, findings in report["hosts"].items()
        if host in hosts
        for f in findings
    }


before_report = load(args.before)
after_report = load(args.after)

common = set(before_report["hosts"]) & set(after_report["hosts"])
skipped = set(before_report["hosts"]) ^ set(after_report["hosts"])

before = open_ports(before_report, common)
after = open_ports(after_report, common)

print(f"Comparing {args.before} -> {args.after}\n")

if skipped:
    print(f"[?] Not compared (only in one scan): {', '.join(sorted(skipped))}")
if before_report["ports_checked"] != after_report["ports_checked"]:
    print("[?] The scans checked different ports, so results may not line up")

opened = after - before
closed = before - after

if not opened and not closed:
    print("No changes.")
for host, port in sorted(opened):
    print(f"[+] NEW:    port {port} is now open on {host}")
for host, port in sorted(closed):
    print(f"[-] CLOSED: port {port} is no longer open on {host}")
