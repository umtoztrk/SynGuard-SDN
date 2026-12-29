"""AI engine of the Docker setup: rates network flows with the XGBoost model."""
import os

import pandas as pd
import uvicorn
import xgboost as xgb

from inference_api import create_app

print("[*] Loading XGBoost AI Engine...")
model = xgb.XGBClassifier()
model.load_model("xgboost_model.json")
print("[+] Model loaded successfully!")

COLUMNS = ["Flow Pkts/s", "Flow Byts/s", "Pkt Size Avg", "Flow IAT Mean"]


def score(flow_ids, inputs):
    return model.predict_proba(pd.DataFrame(inputs, columns=COLUMNS))[:, 1]


app = create_app(score, threshold=0.5, dashboard_url=os.environ.get("DASHBOARD_URL", "http://node-backend:3001"))

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000, log_level="warning")
