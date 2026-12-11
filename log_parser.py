import re


def parse_logs(filename):
    events = []

    with open(filename, "r") as file:

        for line in file:

            line = line.strip()

            if not line:
                continue

            # Detect failed login
            failed_login = re.search(
                r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}).*Failed password for user (\w+) from ([\d.]+)",
                line
            )

            if failed_login:

                timestamp = failed_login.group(1)
                username = failed_login.group(2)
                ip = failed_login.group(3)

                events.append({
                    "timestamp": timestamp,
                    "username": username,
                    "ip": ip,
                    "event": "Failed Login",
                    "status": "failed"
                })

                continue

            # Detect successful login
            successful_login = re.search(
                r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}).*Accepted password for user (\w+) from ([\d.]+)",
                line
            )

            if successful_login:

                timestamp = successful_login.group(1)
                username = successful_login.group(2)
                ip = successful_login.group(3)

                events.append({
                    "timestamp": timestamp,
                    "username": username,
                    "ip": ip,
                    "event": "Successful Login",
                    "status": "success"
                })

    return events