
import asyncio
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from backend.app.services.database import (
    get_all_alerts,
    insert_alert,
    create_alerts_table
)
from backend.app.services.log_reader import analyze_logs
from backend.app.services.ai_investigator import investigate_alert


# Automatically monitor logs every 30 seconds
async def automatic_log_monitor():

    while True:
        try:
            alerts = await asyncio.to_thread(analyze_logs)

            new_count = 0

            for alert in alerts:
                saved = await asyncio.to_thread(insert_alert, alert)

                if saved:
                    new_count += 1

            if new_count:
                print(f"TraceOps: {new_count} new alerts detected!")

        except Exception as error:
            print("Automatic monitoring error:", error)

        await asyncio.sleep(30)


# Start and stop background monitoring with FastAPI
@asynccontextmanager
async def lifespan(app: FastAPI):

    create_alerts_table()

    monitor_task = asyncio.create_task(
        automatic_log_monitor()
    )

    print("TraceOps automatic monitoring started.")

    yield

    monitor_task.cancel()

    try:
        await monitor_task
    except asyncio.CancelledError:
        pass

    print("TraceOps monitoring stopped.")


app = FastAPI(
    title="TraceOps",
    description="AI-Powered Security Operations Platform",
    version="1.0.0",
    lifespan=lifespan
)


app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/")
def home():
    return {
        "message": "Welcome to TraceOps!",
        "status": "Running"
    }


@app.get("/alerts")
def get_alerts():
    return get_all_alerts()


@app.post("/analyze-logs")
def analyze_security_logs():

    alerts = analyze_logs()
    new_alerts = []

    for alert in alerts:
        if insert_alert(alert):
            new_alerts.append(alert)

    return {
        "message": "Log analysis completed",
        "new_alerts": len(new_alerts),
        "alerts": new_alerts
    }


@app.post("/investigate/{alert_id}")
def investigate_specific_alert(alert_id: int):

    alerts = get_all_alerts()

    selected_alert = None

    for alert in alerts:
        if alert["id"] == alert_id:
            selected_alert = alert
            break

    if selected_alert is None:
        raise HTTPException(
            status_code=404,
            detail="Alert not found"
        )

    return investigate_alert(selected_alert)
