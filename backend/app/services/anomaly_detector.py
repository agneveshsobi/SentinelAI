
import numpy as np
from sklearn.ensemble import IsolationForest

from backend.app.services.log_reader import (
    read_logs,
    find_failed_logins,
    find_successful_logins,
    extract_login_details,
    extract_successful_login,
    extract_timestamp
)



def extract_login_features(logs):

    windows = {}

    failed = find_failed_logins(logs)
    successful = find_successful_logins(logs)

    for log in failed:

        details = extract_login_details(log)
        timestamp = extract_timestamp(log)

        if details and timestamp:

            ip = details["ip_address"]

            minute = (timestamp.minute // 5) * 5
            window = timestamp.replace(minute=minute, second=0)

            key = (ip, window)

            if key not in windows:
                windows[key] = {
                    "failed": 0,
                    "successful": 0,
                    "hour": timestamp.hour
                }

            windows[key]["failed"] += 1

    for log in successful:

        details = extract_successful_login(log)
        timestamp = extract_timestamp(log)

        if details and timestamp:

            ip = details["ip_address"]

            minute = (timestamp.minute // 5) * 5
            window = timestamp.replace(minute=minute, second=0)

            key = (ip, window)

            if key not in windows:
                windows[key] = {
                    "failed": 0,
                    "successful": 0,
                    "hour": timestamp.hour
                }

            windows[key]["successful"] += 1

    features = []

    for key, values in windows.items():

        ip = key[0]

        features.append({
            "source_ip": ip,
            "failed_attempts": values["failed"],
            "successful_attempts": values["successful"],
            "login_hour": values["hour"]
        })

    return features



def detect_anomalies(login_records):
    import joblib
    from pathlib import Path
    import numpy as np

    BASE_DIR = Path(__file__).resolve().parents[3]
    MODEL_PATH = BASE_DIR / "backend" / "app" / "models" / "isolation_forest.joblib"

    # Load our previously trained model
    model = joblib.load(MODEL_PATH)

    # Convert new login records into ML features
    data = np.array([
        [
            record["failed_attempts"],
            record["successful_attempts"],
            record["login_hour"]
        ]
        for record in login_records
    ])

    # Predict normal or unusual behaviour
    predictions = model.predict(data)

    anomalies = []

    for index, prediction in enumerate(predictions):
        if prediction == -1:
            record = login_records[index]

            alert = {
                "alert_type": "Unusual Login Behaviour",
                "source_ip": record["source_ip"],
                "failed_attempts": record["failed_attempts"],
                "severity": "Medium"
            }

            anomalies.append(alert)

    return anomalies



if __name__ == "__main__":

    logs = read_logs("data/auth.log")

    login_records = extract_login_features(logs)

    print("\nSentinelAI Login Behaviour Data:")

    for record in login_records:
        print(record)

    print("\nTotal login windows:", len(login_records))

    if len(login_records) < 2:

        print("\nNot enough login data for anomaly detection.")

    else:

        anomalies = detect_anomalies(login_records)

        print("\nSentinelAI ML Anomaly Detection Results:")

        if anomalies:

            for anomaly in anomalies:
                print(anomaly)

        else:

            print("No anomalies detected.")
