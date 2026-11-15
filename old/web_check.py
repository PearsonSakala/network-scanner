import argparse
import urllib.request

parser = argparse.ArgumentParser(description="Check a web server for common misconfigurations")
parser.add_argument("url", help="e.g. http://127.0.0.1:8080")
args = parser.parse_args()

SECURITY_HEADERS = {
    "X-Content-Type-Options": "stops browsers guessing file types",
    "X-Frame-Options": "protects against clickjacking",
    "Content-Security-Policy": "limits what scripts and content can load",
}

try:
    with urllib.request.urlopen(args.url, timeout=5) as response:
        status = response.status
        headers = response.headers
        body = response.read(5000).decode("utf-8", errors="replace")
except Exception as error:
    print(f"Could not connect: {error}")
    raise SystemExit(1)

print(f"Status: {status}")

server = headers.get("Server")
if server:
    print(f"[?] Server header reveals: {server}")

for name, why in SECURITY_HEADERS.items():
    if name not in headers:
        print(f"[!] Missing {name}: {why}")

if "Directory listing for" in body:
    print("[!] Directory listing is enabled: files may be browsable")
