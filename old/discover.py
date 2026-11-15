import subprocess
import xml.etree.ElementTree as ET

targets = ["127.0.0.1", "172.23.75.180", "10.255.255.254"]

result = subprocess.run(
    ["nmap", "-sn", "-oX", "-"] + targets,
    capture_output=True,
    text=True,
)

root = ET.fromstring(result.stdout)

live = []
for host in root.iter("host"):
    state = host.find("status").get("state")
    address = host.find("address").get("addr")
    if state == "up":
        live.append(address)

print("Live hosts:", live)
