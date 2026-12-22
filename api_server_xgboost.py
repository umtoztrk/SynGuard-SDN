from control_channel import inference_app
from ipaddress import IPv4Address
from pydantic import BaseModel, Field
import pandas as pd
import xgboost as xgb
import os
import uvicorn
import time  # ⏱️ ADDED FOR TIMING
import requests
import threading

app = inference_app()

# Proves to the dashboard backend that detection results come from this service.
SERVICE_API_KEY = os.environ.get("SERVICE_API_KEY")
if not SERVICE_API_KEY:
    raise RuntimeError("SERVICE_API_KEY is not set. Use the same value as the Node.js backend, see .env.example")

# Below this rate nothing can be a flood. The model is not reliable there: it rates single
# empty packets (less than one per second) as an attack, which got normal hosts blocked.
MIN_FLOOD_PKTS_PER_S = 10

# Above this rate everything is a flood. The model only knows floods of empty packets: with
# 20 bytes of content or with UDP, it allowed more than 100,000 packets per second. A download
# at full speed reached 21,000 in the Mininet lab.
MAX_NORMAL_PKTS_PER_S = 50000

print("\n" + "="*50)
print("[*] Loading XGBoost AI Engine...")
model = xgb.XGBClassifier()
model.load_model("xgboost_model.json")
print("[+] Model loaded successfully with DataFrame compatibility!")
print("="*50 + "\n")

class FeatureSet(BaseModel):
    Flow_Pkts_per_s: float = Field(ge=0, allow_inf_nan=False)
    Flow_Byts_per_s: float = Field(ge=0, allow_inf_nan=False)
    Pkt_Size_Avg: float = Field(ge=0, allow_inf_nan=False)
    Flow_IAT_Mean: float = Field(ge=0, allow_inf_nan=False)

# The addresses are printed to the terminal and forwarded to the dashboard, so free
# text (for example terminal escape codes) must not get through. IPv4 only, like the
# controller: an IPv6 address may carry any text after a "%" (the zone ID).
class Payload(BaseModel):
    flow_id: str = Field(max_length=100)
    src_ip: IPv4Address
    dst_ip: IPv4Address
    features: FeatureSet

# --- FUNCTION TO SEND LIVE DATA TO DASHBOARD ---
def send_to_dashboard(src_ip, status, prob, det_time, pkts_per_s):
    try:
        url = "http://node-backend:3001/api/traffic-log" 
        payload = {
            "src_ip": src_ip,
            "status": status,
            "probability": float(prob),
            "detection_time": f"{det_time:.1f} ms", # ACTUAL time measured by Python!
            "packets_per_second": pkts_per_s # Measured by the SDN controller
        }
        response = requests.post(url, json=payload, headers={"X-Service-Key": SERVICE_API_KEY}, timeout=1)
        response.raise_for_status()  # A rejected key must be visible in the log
    except Exception as e:
        print(f"\n\033[91m[!] DASHBOARD BAĞLANTI HATASI: {e}\033[0m")
        #pass
# --------------------------------------------------

@app.post("/predict")
async def predict(data: Payload):
    # ⏱️ START THE TIMER
    start_time = time.time() 
    
    f = data.features
    
    if f.Pkt_Size_Avg <= 70:
        f.Pkt_Size_Avg = 0.0
        f.Flow_Byts_per_s = 0.0

    iat_micros = f.Flow_IAT_Mean * 1000000 
    
    data_dict = {
        'Flow Pkts/s': [f.Flow_Pkts_per_s],
        'Flow Byts/s': [f.Flow_Byts_per_s],
        'Pkt Size Avg': [f.Pkt_Size_Avg],
        'Flow IAT Mean': [iat_micros]
    }
    vector_df = pd.DataFrame(data_dict)
    
    # AI PREDICTION
    prediction = model.predict(vector_df)[0]
    
    # Calculate DDoS probability (percentage) to fill the gauge in the UI!
    try:
        prob = float(model.predict_proba(vector_df)[0][1])
    except:
        prob = 1.0 if prediction == 1 else 0.0

    if f.Flow_Pkts_per_s < MIN_FLOOD_PKTS_PER_S:
        prediction, prob = 0, 0.0
    elif f.Flow_Pkts_per_s > MAX_NORMAL_PKTS_PER_S:
        prediction, prob = 1, 1.0
    
    # ⏱️ STOP THE TIMER
    end_time = time.time()
    decision_time = end_time - start_time
    decision_ms = decision_time * 1000  # Convert seconds to milliseconds (ms)
    
    label = "attack" if int(prediction) == 1 else "benign"
    action = "drop" if label == "attack" else "allow"
    
    # Formatted status message for the dashboard
    dashboard_status = "DDoS (DROP)" if label == "attack" else "Normal (ALLOW)"
    
    # NOTIFY THE DASHBOARD (Run in background to avoid network lag)
    threading.Thread(target=send_to_dashboard, args=(str(data.src_ip), dashboard_status, prob, decision_ms, f.Flow_Pkts_per_s)).start()
    
    color = '\033[91m' if label == "attack" else '\033[92m'
    print(f"\n[+] Flow: {data.src_ip} -> {data.dst_ip}")
    print(f"    ├─ Pkts/s : {f.Flow_Pkts_per_s:.2f}")
    print(f"    ├─ Byts/s : {f.Flow_Byts_per_s:.2f}")
    print(f"    ├─ Size   : {f.Pkt_Size_Avg:.1f}")
    print(f"    ├─ IAT    : {iat_micros:.2f} µs") 
    print(f"    ├─ ⏱️ AI Decision Time: {decision_time:.5f} sec ({decision_ms:.2f} ms)")
    print(f"    => {color}DECISION: {label.upper()} | ACTION: {action.upper()}\033[0m")
    
    return {"action": action, "label": label}

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000, log_level="warning")
