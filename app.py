from flask import Flask, render_template
from collections import Counter

from log_parser import parse_logs
from detector import detect_threats


app = Flask(__name__)


# =========================================================
# HELPER FUNCTION
# =========================================================

def get_security_data():

    # Read and parse authentication logs
    events = parse_logs("logs/auth.log")

    # Detect security threats
    alerts = detect_threats(events)


    # =====================================================
    # COUNT ALERT SEVERITY
    # =====================================================

    high_severity = 0
    medium_severity = 0

    for alert in alerts:

        if alert["severity"] == "HIGH":
            high_severity += 1

        elif alert["severity"] == "MEDIUM":
            medium_severity += 1


    # =====================================================
    # SECURITY STATUS
    # =====================================================

    if high_severity > 0:

        security_status = "THREATS DETECTED"

    elif medium_severity > 0:

        security_status = "MONITOR"

    else:

        security_status = "SECURE"


    # =====================================================
    # THREAT ACTIVITY BY HOUR
    # =====================================================

    hourly_counts = Counter()

    for event in events:

        if event["status"] == "failed":

            hour = event["timestamp"][11:13] + ":00"

            hourly_counts[hour] += 1


    threat_activity = [

        {
            "hour": hour,
            "count": count
        }

        for hour, count
        in sorted(hourly_counts.items())

    ]


    # =====================================================
    # SECURITY SCORE
    # =====================================================

    security_score = 100


    # Deduct points for HIGH severity alerts
    security_score -= high_severity * 20


    # Deduct points for MEDIUM severity alerts
    security_score -= medium_severity * 10


    # Count failed authentication attempts
    failed_attempts = 0

    for event in events:

        if event["status"] == "failed":

            failed_attempts += 1


    # Additional penalty for repeated failed logins
    security_score -= failed_attempts * 2


    # Keep score between 0 and 100
    security_score = max(
        0,
        min(100, security_score)
    )


    # =====================================================
    # RETURN SECURITY DATA
    # =====================================================

    return {

        "events": events,

        "alerts": alerts,

        "total_events": len(events),

        "security_alerts": len(alerts),

        "high_severity": high_severity,

        "medium_severity": medium_severity,

        "security_status": security_status,

        "security_score": security_score,

        "threat_activity": threat_activity

    }


# =========================================================
# DASHBOARD
# =========================================================

@app.route("/")
def dashboard():

    data = get_security_data()

    return render_template(

        "dashboard.html",

        total_events=data["total_events"],

        security_alerts=data["security_alerts"],

        high_severity=data["high_severity"],

        medium_severity=data["medium_severity"],

        security_status=data["security_status"],

        security_score=data["security_score"],

        incidents=data["alerts"],

        threat_activity=data["threat_activity"]

    )


# =========================================================
# SECURITY EVENTS
# =========================================================

@app.route("/events")
def security_events():

    data = get_security_data()

    return render_template(

        "events.html",

        events=data["events"]

    )


# =========================================================
# INCIDENTS
# =========================================================

@app.route("/incidents")
def incidents():

    data = get_security_data()

    return render_template(

        "incidents.html",

        incidents=data["alerts"]

    )


# =========================================================
# THREAT DETECTION
# =========================================================

@app.route("/threats")
def threats():

    data = get_security_data()

    return render_template(

        "threats.html",

        incidents=data["alerts"]

    )


# =========================================================
# LOG ANALYSIS
# =========================================================

@app.route("/logs")
def logs():

    data = get_security_data()

    return render_template(

        "logs.html",

        events=data["events"]

    )


# =========================================================
# REPORTS
# =========================================================

@app.route("/reports")
def reports():

    data = get_security_data()

    return render_template(

        "reports.html",

        total_events=data["total_events"],

        security_alerts=data["security_alerts"],

        high_severity=data["high_severity"],

        medium_severity=data["medium_severity"],

        security_status=data["security_status"],

        security_score=data["security_score"]

    )


# =========================================================
# CONFIGURATION
# =========================================================

@app.route("/configuration")
def configuration():

    return render_template(

        "configuration.html"

    )


# =========================================================
# INCIDENT INVESTIGATION
# =========================================================

@app.route("/incident/<int:incident_id>")
def investigate_incident(incident_id):

    data = get_security_data()

    alerts = data["alerts"]

    events = data["events"]


    # Check whether incident exists

    if incident_id < 0 or incident_id >= len(alerts):

        return "Incident not found", 404


    # Get selected incident

    incident = alerts[incident_id]


    # Find events related to the incident IP

    related_events = []

    for event in events:

        if event["ip"] == incident["ip"]:

            related_events.append(event)


    return render_template(

        "incident.html",

        incident=incident,

        related_events=related_events

    )


# =========================================================
# LIVE ALERT API
# =========================================================

@app.route("/api/alerts")
def api_alerts():

    data = get_security_data()

    return {

        "total_events":
            data["total_events"],

        "security_alerts":
            data["security_alerts"],

        "high_severity":
            data["high_severity"],

        "medium_severity":
            data["medium_severity"],

        "security_status":
            data["security_status"],

        "security_score":
            data["security_score"],

        "incidents":
            data["alerts"],

        "threat_activity":
            data["threat_activity"]

    }


# =========================================================
# START SERVER
# =========================================================

if __name__ == "__main__":

    app.run(debug=True)