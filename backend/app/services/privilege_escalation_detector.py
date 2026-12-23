
def detect_privilege_escalation(logs):
    alerts = []

    for log in logs:

        if "Successful su for" in log and "by www-data" in log:
            alerts.append({
                "alert_type": "Suspicious User Switching",
                "source_ip": None,
                "failed_attempts": 0,
                "severity": "High",
                "description": log.strip()
            })

        elif "sudo:" in log and "/etc/shadow" in log:
            alerts.append({
                "alert_type": "Sensitive File Access",
                "source_ip": None,
                "failed_attempts": 0,
                "severity": "Critical",
                "description": log.strip()
            })

        elif "sudo:" in log and "USER=root" in log and "/root/" in log:
            alerts.append({
                "alert_type": "Suspicious Root Directory Access",
                "source_ip": None,
                "failed_attempts": 0,
                "severity": "High",
                "description": log.strip()
            })

    return alerts
