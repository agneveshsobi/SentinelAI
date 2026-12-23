
import pandas as pd
import joblib
from pathlib import Path
from sklearn.ensemble import IsolationForest

# Get project paths
BASE_DIR = Path(__file__).resolve().parents[3]

DATA_PATH = BASE_DIR / "data" / "normal_login_data.csv"
MODEL_PATH = BASE_DIR / "backend" / "app" / "models" / "isolation_forest.joblib"

# Load training data
data = pd.read_csv(DATA_PATH)

# Select login behaviour features
features = data[
    ["failed_attempts", "successful_attempts", "login_hour"]
]

# Create and train the model
model = IsolationForest(
    contamination=0.1,
    random_state=42
)

model.fit(features)

# Save the trained model
joblib.dump(model, MODEL_PATH)

print("SentinelAI ML model trained successfully!")
print("Training records:", len(features))
print("Model saved at:", MODEL_PATH)

