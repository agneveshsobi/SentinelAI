
import sqlite3


def get_connection():

    connection = sqlite3.connect("data/sentinelai.db")

    # Add description column to older databases if it doesn't exist
    cursor = connection.cursor()
    cursor.execute("PRAGMA table_info(alerts)")
    columns = [column[1] for column in cursor.fetchall()]

    if columns and "description" not in columns:
        cursor.execute("ALTER TABLE alerts ADD COLUMN description TEXT")
        connection.commit()

    return connection


def create_alerts_table():

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_type TEXT,
            source_ip TEXT,
            failed_attempts INTEGER,
            severity TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            description TEXT
        )
    """)

    connection.commit()
    connection.close()

    print("Alerts table created successfully!")


def insert_alert(alert):

    connection = get_connection()
    cursor = connection.cursor()

    source_ip = alert.get("source_ip")
    failed_attempts = alert.get("failed_attempts", 0)

    cursor.execute("""
        SELECT id FROM alerts
        WHERE alert_type = ?
        AND source_ip IS ?
        AND created_at >= datetime('now', '-10 minutes')
    """, (
        alert["alert_type"],
        source_ip
    ))

    existing_alert = cursor.fetchone()

    if existing_alert:
        connection.close()
        print("Duplicate alert detected. Skipping.")
        return False

    cursor.execute("""
        INSERT INTO alerts (
            alert_type,
            source_ip,
            failed_attempts,
            severity,
            description
        )
        VALUES (?, ?, ?, ?, ?)
    """, (
        alert["alert_type"],
        source_ip,
        failed_attempts,
        alert["severity"],
        alert.get("description")
    ))

    connection.commit()
    connection.close()

    print("New alert saved to database!")
    return True


def get_all_alerts():

    connection = get_connection()
    connection.row_factory = sqlite3.Row

    cursor = connection.cursor()
    cursor.execute("SELECT * FROM alerts")

    alerts = cursor.fetchall()

    connection.close()

    return [dict(alert) for alert in alerts]


if __name__ == "__main__":

    alerts = get_all_alerts()

    print("\nStored SentinelAI Alerts:")

    for alert in alerts:
        print(alert)
