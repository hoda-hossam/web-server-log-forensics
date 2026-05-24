import re
from collections import Counter, defaultdict

log_files = ["acunetix.txt", "netsparker.txt", "w3af.txt"]

attack_patterns = {
    "SQL Injection": r"('|%27|union|select|information_schema|or%201=1|or 1=1|--|%2d%2d|sleep\(|benchmark\()",
    "XSS": r"(<script|%3cscript|alert\(|onerror=|onload=|javascript:|%3cimg|document\.cookie)",
    "Directory Traversal": r"(\.\./|%2e%2e%2f|etc/passwd|boot.ini)",
    "Scanner Activity": r"(acunetix|netsparker|w3af|nikto|sqlmap|nessus)"
}

ip_counter = Counter()
attack_counter = Counter()
ip_attacks = defaultdict(Counter)
findings = []

def extract_ip(line):
    match = re.match(r"^(\S+)", line)
    if match:
        return match.group(1).replace('"', '')
    return "Unknown"

def extract_time(line):
    match = re.search(r"\[(.*?)\]", line)
    return match.group(1) if match else "Unknown"

def extract_path(line):
    match = re.search(r'"(GET|POST|HEAD|PUT|DELETE)\s+([^ ]+)', line)
    return match.group(2) if match else "Unknown"

for file in log_files:
    try:
        with open(file, "r", errors="ignore") as f:
            for line in f:
                ip = extract_ip(line)
                time = extract_time(line)
                path = extract_path(line)
                lower_line = line.lower()

                ip_counter[ip] += 1

                for attack, pattern in attack_patterns.items():
                    if re.search(pattern, lower_line):
                        attack_counter[attack] += 1
                        ip_attacks[ip][attack] += 1
                        findings.append((file, ip, time, attack, path, line.strip()))
                        break

                if re.search(r"(login|signin|admin|wp-login)", lower_line):
                    ip_attacks[ip]["Possible Brute Force"] += 1

    except FileNotFoundError:
        print(f"[!] File not found: {file}")

print("========== WEB SERVER LOG FORENSICS REPORT ==========\n")

print("1) Top IPs by Number of Requests")
for ip, count in ip_counter.most_common(10):
    print(f"{ip}: {count} requests")

print("\n2) Attack Summary")
for attack, count in attack_counter.items():
    print(f"{attack}: {count}")

print("\n3) Suspicious IP Correlation")
for ip, attacks in ip_attacks.items():
    total = sum(attacks.values())
    if total > 0:
        print(f"\nIP: {ip}")
        for attack, count in attacks.items():
            print(f"  - {attack}: {count}")

print("\n4) Possible DDoS / Abnormal Behavior")
for ip, count in ip_counter.most_common(10):
    if count >= 100:
        print(f"{ip}: {count} requests -> High request volume / possible DDoS-like behavior")

print("\n5) Sample Evidence")
file_counts = {}
for file, ip, time, attack, path, line in findings:

    if file not in file_counts:
        file_counts[file] = 0

    if file_counts[file] < 20:

        print("\n--------------------------------")
        print(f"File: {file}")
        print(f"IP: {ip}")
        print(f"Time: {time}")
        print(f"Attack Type: {attack}")
        print(f"Path: {path}")
        print(f"Evidence Log: {line}")

        file_counts[file] += 1
