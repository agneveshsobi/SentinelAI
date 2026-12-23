
import re
from datetime import datetime
from backend.app.services.database import insert_alert
from backend.app.services.privilege_escalation_detector import detect_privilege_escalation


def extract_timestamp(log):
    try:
        timestamp_text = " ".join(log.split()[:3])

        timestamp = datetime.strptime(
            timestamp_text,
            "%b %d %H:%M:%S"
        )

        return timestamp

    except ValueError:
        return None


def read_logs(file_path):
    with open(file_path, "r") as file:
        logs = file.readlines()
    return logs


def find_failed_logins(logs):
    failed_logins = []

    for log in logs:
        if "Failed password" in log:
            failed_logins.append(log.strip())

    return failed_logins


def extract_login_details(log):
    pattern = r"Failed password for (?:invalid user )?(\S+) from (\S+) port (\d+)"
    match = re.search(pattern, log)

    if match:
        return {
            "username": match.group(1),
            "ip_address": match.group(2),
            "port": match.group(3)
        }

    return None


def extract_successful_login(log):
    pattern = r"Accepted password for (\S+) from (\S+) port (\d+)"
    match = re.search(pattern, log)

    if match:
        return {
            "username": match.group(1),
            "ip_address": match.group(2),
            "port": match.group(3)
        }

    return None


def find_successful_logins(logs):
    successful_logins = []

    for log in logs:
        if "Accepted password" in log:
            successful_logins.append(log.strip())

    return successful_logins



def detect_suspicious_successful_logins(failed, successful):
    alerts = []

    failed_attempts = {}

    # Group failed login timestamps by IP
    for log in failed:
        details = extract_login_details(log)
        timestamp = extract_timestamp(log)

        if details and timestamp:
            ip = details["ip_address"]

            if ip not in failed_attempts:
                failed_attempts[ip] = []

            failed_attempts[ip].append(timestamp)

    # Check successful logins
    for log in successful:
        details = extract_successful_login(log)
        success_time = extract_timestamp(log)

        if details and success_time:
            ip = details["ip_address"]

            if ip in failed_attempts:

                recent_failures = [
                    time for time in failed_attempts[ip]
                    if 0 <= (success_time - time).total_seconds() <= 300
                ]

                if len(recent_failures) >= 3:
                    alerts.append({
                        "alert_type": "Suspicious Successful Login",
                        "source_ip": ip,
                        "username": details["username"],
                        "failed_attempts": len(recent_failures),
                        "severity": "High"
                    })

    return alerts



def detect_brute_force(ip_counts, threshold=3):
    alerts = []

    for ip, count in ip_counts.items():
        if count >= threshold:
            alerts.append({
                "alert_type": "Possible Brute-Force Attack",
                "source_ip": ip,
                "failed_attempts": count,
                "severity": "High"
            })

    return alerts

def count_attempts(failed):
    ip_counts = {}

    for log in failed:
        details = extract_login_details(log)

        if details:
            ip = details["ip_address"]

            if ip in ip_counts:
                ip_counts[ip] += 1
            else:
                ip_counts[ip] = 1

    return ip_counts




def analyze_logs():
    logs = read_logs("data/auth.log")

    # Find failed and successful logins
    failed = find_failed_logins(logs)
    successful = find_successful_logins(logs)

    # Detect brute-force attacks
    counts = count_attempts(failed)
    brute_force_alerts = detect_brute_force(counts)

    # Detect suspicious successful logins
    suspicious_login_alerts = detect_suspicious_successful_logins(
        failed,
        successful
    )

    # Detect privilege escalation
    privilege_escalation_alerts = detect_privilege_escalation(logs)

    # Run ML anomaly detection
    from backend.app.services.anomaly_detector import (
        extract_login_features,
        detect_anomalies
    )

    login_records = extract_login_features(logs)
    ml_alerts = detect_anomalies(login_records)

    # Combine all alerts
    alerts = (
        brute_force_alerts
        + suspicious_login_alerts
        + privilege_escalation_alerts
        + ml_alerts
    )

    return alerts




if __name__ == "__main__":
    logs = read_logs("data/auth.log")
    failed = find_failed_logins(logs)
    counts = count_attempts(failed)

    print("\nFailed Login Attempts Per IP:")
    for ip, count in counts.items():
        print(ip, count)

    alerts = detect_brute_force(counts)

    if alerts:
        print("\nSentinelAI Security Alerts:")

        for alert in alerts:
            print(alert)
            insert_alert(alert)
    else:
        print("No suspicious activity detected.")
