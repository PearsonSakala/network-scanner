import argparse
import json

parser = argparse.ArgumentParser()
parser.add_argument("before")
parser.add_argument("after")
args = parser.parse_args()


def load_open_ports(path):
    with open(path) as file:
        report = json.load(file)
    open_ports = set()
    for host, findings in report["hosts"].items():
        for f in findings:
            open_ports.add((host, f["port"]))
    return open_ports


before = load_open_ports(args.before)
after = load_open_ports(args.after)

for host, port in sorted(after - before):
    print(f"[+] NEW:    port {port} is now open on {host}")
for host, port in sorted(before - after):
    print(f"[-] CLOSED: port {port} is no longer open on {host}")
