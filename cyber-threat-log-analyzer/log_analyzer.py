import sys
from collections import Counter
import re

FAILED_PATTERN = re.compile(r"FAILED_LOGIN.*ip=(\d+\.\d+\.\d+\.\d+)")
BLOCKED_PATTERN = re.compile(r"BLOCKED.*ip=(\d+\.\d+\.\d+\.\d+)")


def analyze_log(path: str):
    failed_ips = Counter()
    blocked_ips = Counter()

    with open(path, "r", encoding="utf-8") as file:
        for line in file:
            failed_match = FAILED_PATTERN.search(line)
            blocked_match = BLOCKED_PATTERN.search(line)

            if failed_match:
                failed_ips[failed_match.group(1)] += 1
            if blocked_match:
                blocked_ips[blocked_match.group(1)] += 1

    print("Cyber Threat Log Report")
    print("=" * 25)
    print("\nFailed Login Attempts:")
    for ip, count in failed_ips.most_common():
        status = "POSSIBLE BRUTE FORCE" if count >= 3 else "Monitor"
        print(f"{ip}: {count} attempts - {status}")

    print("\nBlocked IP Events:")
    for ip, count in blocked_ips.most_common():
        print(f"{ip}: {count} blocked events")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python3 log_analyzer.py sample_logs.txt")
        sys.exit(1)
    analyze_log(sys.argv[1])
