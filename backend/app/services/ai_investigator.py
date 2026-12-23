
import requests


def investigate_alert(alert):

    prompt = f"""
    You are an experienced SOC analyst.

    Investigate this security alert:

    Alert Type: {alert.get('alert_type')}
    Severity: {alert.get('severity')}
    Source IP: {alert.get('source_ip')}
    Failed Attempts: {alert.get('failed_attempts')}
    Description: {alert.get('description')}

    Provide:
    1. Explanation: What happened?
    2. Risk: Why is it dangerous?
    3. Recommendation: What should a SOC analyst do next?

    Use simple language.
    Only use the information provided.
    Do not invent missing evidence.
    """

    try:
        response = requests.post(
            "http://localhost:11434/api/generate",
            json={
                "model": "qwen2.5:1.5b",
                "prompt": prompt,
                "stream": False
            },
            timeout=120
        )

        response.raise_for_status()

        result = response.json()

        return {
            "alert_type": alert.get("alert_type"),
            "severity": alert.get("severity"),
            "source_ip": alert.get("source_ip"),
            "description": alert.get("description"),
            "ai_investigation": result["response"]
        }

    except requests.exceptions.RequestException as error:

        return {
            "alert_type": alert.get("alert_type"),
            "severity": alert.get("severity"),
            "error": "Could not connect to the AI model.",
            "details": str(error)
        }
