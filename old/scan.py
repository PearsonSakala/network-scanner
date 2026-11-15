import subprocess
import xml.etree.ElementTree as ET

target = "127.0.0.1"
ports = "21,22,23,80,443,3306,8000,8080"

# Judged by the service Nmap actually detected
RISKY_SERVICES = {
    "ftp": "FTP sends passwords unencrypted",
    "telnet": "Telnet sends everything unencrypted",
    "mysql": "Database service should not be publicly reachable",
}

# What we normally expect to find on well-known ports
EXPECTED = {
    "21": "ftp",
    "22": "ssh",
    "23": "telnet",
    "80": "http",
    "3306": "mysql",
}

result = subprocess.run(
    ["nmap", "-sV", "-p", ports, "-oX", "-", target],
    capture_output=True,
    text=True,
)

root = ET.fromstring(result.stdout)

for port in root.iter("port"):
    number = port.get("portid")
    state = port.find("state").get("state")

    if state != "open":
        continue

    service = port.find("service")
    name = service.get("name", "unknown")
    product = service.get("product", "unknown")

    print(f"Port {number}: open - {name} ({product})")

    if name in RISKY_SERVICES:
        print(f"   [!] WARNING: {RISKY_SERVICES[name]}")

    expected = EXPECTED.get(number)
    if expected and name != expected:
        print(f"   [?] Port {number} normally runs {expected}, but found {name}")
