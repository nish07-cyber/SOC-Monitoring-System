from collections import defaultdict
from datetime import datetime


def detect_threats(events):

    alerts = []

    failed_by_ip = defaultdict(list)

    # Group failed login events by source IP
    for event in events:

        if event["status"] == "failed":
            failed_by_ip[event["ip"]].append(event)


    # Analyze each source IP
    for ip, failed_events in failed_by_ip.items():

        failed_events.sort(
            key=lambda event: datetime.strptime(
                event["timestamp"],
                "%Y-%m-%d %H:%M:%S"
            )
        )

        # -----------------------------------------
        # 60-SECOND WINDOW ANALYSIS
        # -----------------------------------------

        for i in range(len(failed_events)):

            first_event = failed_events[i]

            first_time = datetime.strptime(
                first_event["timestamp"],
                "%Y-%m-%d %H:%M:%S"
            )

            window_events = []

            for event in failed_events[i:]:

                event_time = datetime.strptime(
                    event["timestamp"],
                    "%Y-%m-%d %H:%M:%S"
                )

                difference = (
                    event_time - first_time
                ).total_seconds()

                if difference <= 60:
                    window_events.append(event)
                else:
                    break


            count = len(window_events)

            # -----------------------------------------
            # MULTIPLE USER DETECTION
            # -----------------------------------------

            usernames = set()

            for event in window_events:
                usernames.add(event["username"])


            if count >= 3 and len(usernames) >= 3:

                alert = {
                    "timestamp": first_event["timestamp"],
                    "ip": ip,
                    "username": ", ".join(sorted(usernames)),
                    "type": "Multiple Account Attack Pattern",
                    "severity": "HIGH",
                    "count": count,
                    "mitre_id": "T1110.003",
                    "mitre_technique": "Password Spraying",
                    "description": (
                        str(count)
                        + " failed login attempts targeting "
                        + str(len(usernames))
                        + " different accounts from "
                        + ip
                        + " within 60 seconds."
                    ),
                    "recommendation": (
                        "Investigate the source IP and review "
                        "the targeted accounts for coordinated "
                        "authentication attempts."
                    )
                }

                alerts.append(alert)

                break


            # -----------------------------------------
            # BRUTE FORCE DETECTION
            # -----------------------------------------

            if count >= 5:

                alert = {
                    "timestamp": first_event["timestamp"],
                    "ip": ip,
                    "username": first_event["username"],
                    "type": "Possible Brute Force",
                    "severity": "HIGH",
                    "count": count,
                    "mitre_id": "T1110",
                    "mitre_technique": "Brute Force",
                    "description": (
                        str(count)
                        + " failed login attempts detected "
                        + "from "
                        + ip
                        + " within 60 seconds."
                    ),
                    "recommendation": (
                        "Investigate the source IP and consider "
                        "blocking repeated authentication attempts."
                    )
                }

                alerts.append(alert)

                break


            # -----------------------------------------
            # SUSPICIOUS LOGIN DETECTION
            # -----------------------------------------

            elif count >= 3:

                alert = {
                    "timestamp": first_event["timestamp"],
                    "ip": ip,
                    "username": first_event["username"],
                    "type": "Suspicious Login Activity",
                    "severity": "MEDIUM",
                    "count": count,
                    "mitre_id": "T1110",
                    "mitre_technique": "Brute Force",
                    "description": (
                        str(count)
                        + " failed login attempts detected "
                        + "from "
                        + ip
                        + " within 60 seconds."
                    ),
                    "recommendation": (
                        "Monitor the source IP and investigate "
                        "the affected account."
                    )
                }

                alerts.append(alert)

                break


    return alerts