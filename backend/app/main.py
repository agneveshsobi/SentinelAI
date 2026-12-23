
from fastapi import FastAPI

from backend.app.services.database import get_all_alerts, insert_alert
from backend.app.services.log_reader import analyze_logs

from fastapi import FastAPI, HTTPException
from backend.app.services.ai_investigator import investigate_alert

app = FastAPI(
    title="SentinelAI",
    description="AI-Powered Security Operations Platform",
    version="1.0.0"
)


@app.get("/")
def home():
    return {
        "message": "Welcome to SentinelAI!",
        "status": "Running"
    }


@app.get("/alerts")
def get_alerts():

    alerts = get_all_alerts()

    return {
        "total_alerts": len(alerts),
        "alerts": alerts
    }



@app.post("/analyze-logs")
def analyze_logs_endpoint():
    alerts = analyze_logs()

    saved_count = 0

    for alert in alerts:
        result = insert_alert(alert)

        if result:
            saved_count += 1

    return {
        "message": "Log analysis completed",
        "detected_alerts": len(alerts),
        "new_alerts": saved_count,
        "alerts": alerts
    }

@app.post("/investigate/{alert_id}")
def investigate(alert_id: int):

    alerts = get_all_alerts()

    selected_alert = next(
        (alert for alert in alerts if alert["id"] == alert_id),
        None
    )

    if selected_alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")

    report = investigate_alert(selected_alert)

    return report