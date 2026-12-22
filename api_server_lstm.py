from control_channel import inference_app
from ipaddress import IPv4Address
from pydantic import BaseModel, Field
import numpy as np
import tensorflow as tf
import pickle
from collections import OrderedDict, deque
import os
import time
import uvicorn
import requests
import threading

app = inference_app()

# Proves to the dashboard backend that detection results come from this service.
SERVICE_API_KEY = os.environ.get("SERVICE_API_KEY")
if not SERVICE_API_KEY:
    raise RuntimeError("SERVICE_API_KEY is not set. Use the same value as the Node.js backend, see .env.example")

print("[YÜKLENİYOR] LSTM Modeli ve Scaler hafızaya alınıyor...")

MODEL_PATH = "production_model.keras"
SCALER_PATH = "scaler.pkl"

# Modeli ve Scaler'ı Yükle
model = tf.keras.models.load_model(MODEL_PATH)
with open(SCALER_PATH, 'rb') as f:
    scaler = pickle.load(f)

# Senin Notebook'un tespit ettiği en iyi eşik değeri!
THRESHOLD = 0.88  

print(f"[HAZIR] LSTM Yapay Zeka Canlı Savunma İçin Bekliyor! (Eşik: {THRESHOLD})")

# Below this rate nothing can be a flood. The model is not reliable there: it rates single
# empty packets (less than one per second) as an attack, which got normal hosts blocked.
MIN_FLOOD_PKTS_PER_S = 10

# Above this rate everything is a flood. The model only knows floods of empty packets: with
# 20 bytes of content or with UDP, it allowed more than 100,000 packets per second. A download
# at full speed reached 21,000 in the Mininet lab.
MAX_NORMAL_PKTS_PER_S = 50000

# The last 10 measurements of each flow. Attackers can forge any number of source
# addresses, so the oldest flows are dropped instead of filling the memory.
MAX_FLOWS = 10000
flow_buffer = OrderedDict()
# FastAPI runs requests in parallel threads, and they all share flow_buffer
flow_lock = threading.Lock()

class FeatureSet(BaseModel):
    Flow_Pkts_per_s: float = Field(ge=0, allow_inf_nan=False)
    Flow_Byts_per_s: float = Field(ge=0, allow_inf_nan=False)
    Pkt_Size_Avg: float = Field(ge=0, allow_inf_nan=False)
    Flow_IAT_Mean: float = Field(ge=0, allow_inf_nan=False)

# Same input rules as api_server_xgboost.py
class FlowData(BaseModel):
    flow_id: str = Field(max_length=100)
    src_ip: IPv4Address
    dst_ip: IPv4Address
    features: FeatureSet

def send_to_dashboard(src_ip, status, prob, det_time, pkts_per_s):
    try:
        # Node.js backend'ine veriyi fırlat
        url = "http://127.0.0.1:3001/api/traffic-log" 
        payload = {
            "src_ip": str(src_ip),
            "status": status,
            "probability": float(prob),
            "detection_time": f"{det_time:.1f} ms",
            "packets_per_second": pkts_per_s
        }
        # Timeout'u kısa tutuyoruz ki ağ kilitlenmesin
        response = requests.post(url, json=payload, headers={"X-Service-Key": SERVICE_API_KEY}, timeout=1)
        response.raise_for_status()  # A rejected key must be visible in the log
    except Exception as e:
        print(f"[!] Dashboard connection error: {e}")

@app.post("/predict")
def predict_flow(data: FlowData):
    start_time = time.time()
    f = data.features
    flow_id = data.flow_id

    # -------------------------------------------------------------
    # 👑 ŞAMPİYONUN MÜHENDİSLİK HİLELERİ (L2 / L7 UYUMU)
    # -------------------------------------------------------------
    # 1. 70 Byte (Boş Payload) Filtresi
    pkt_size = f.Pkt_Size_Avg
    if pkt_size <= 70:
        pkt_size = 0.0
        flow_byts_s = 0.0  # Paket boşsa bant genişliği de sıfırdır
    else:
        flow_byts_s = f.Flow_Byts_per_s

    # 2. IAT Mikrosaniye (µs) Dönüşümü
    iat_micros = f.Flow_IAT_Mean * 1000000.0

    # 3. Modelin Eğitildiği Formattaki Gerçek Öznitelikler
    current_features = [
        f.Flow_Pkts_per_s,
        flow_byts_s,
        pkt_size,
        iat_micros
    ]
    # -------------------------------------------------------------

    # 4. Veriyi Ölçekle
    scaled_features = scaler.transform([current_features])[0]

    # 5. Zekice Hafıza Yönetimi (Sıfır padding YOK, Anında kopyalama VAR!)
    with flow_lock:
        if flow_id not in flow_buffer:
            # İlk gelen veriyi 10 kere kopyalayarak kuyruğu anında doldur
            flow_buffer[flow_id] = deque([scaled_features] * 10, maxlen=10)
            if len(flow_buffer) > MAX_FLOWS:
                flow_buffer.popitem(last=False)
        else:
            # Yeni gelen veriyi ekle
            flow_buffer[flow_id].append(scaled_features)
            flow_buffer.move_to_end(flow_id)

        # 6. Modeli tahmin için hazırla -> Shape: (1, 10, 4)
        sequence = list(flow_buffer[flow_id])
    X_predict = np.array([sequence])

    # 7. TAHMİN (PREDICTION)
    prediction = model.predict(X_predict, verbose=0)[0][0]
    if f.Flow_Pkts_per_s < MIN_FLOOD_PKTS_PER_S:
        prediction = 0.0
    elif f.Flow_Pkts_per_s > MAX_NORMAL_PKTS_PER_S:
        prediction = 1.0
    decision_ms = (time.time() - start_time) * 1000

    # 8. Yeni Eşik Değeriyle Karar (Notebook'taki 0.88 değeri)
    # ... (önceki model.predict kodları vb. buralar aynı) ...

    # 8. Yeni Eşik Değeriyle Karar (0.88)
    if prediction >= THRESHOLD:
        # Start over with this flow. Its block ends after 60 seconds, and the old measurements of the
        # attack would otherwise get normal traffic blocked again.
        with flow_lock:
            flow_buffer.pop(flow_id, None)
        print(f"🚨 [DDoS TESPİT] Kaynak: {data.src_ip} | Olasılık: %{prediction*100:.2f} -> DROP")
        
        # DASHBOARD'A HABER VER (Arka planda çalıştır ki SDN yavaşlamasın)
        threading.Thread(target=send_to_dashboard, args=(data.src_ip, "DDoS (DROP)", prediction, decision_ms, f.Flow_Pkts_per_s)).start()
        
        return {"action": "drop"}
    else:
        print(f"✅ [NORMAL] Kaynak: {data.src_ip} | Olasılık: %{prediction*100:.2f}")
        
        # DASHBOARD'A HABER VER
        threading.Thread(target=send_to_dashboard, args=(data.src_ip, "Normal (ALLOW)", prediction, decision_ms, f.Flow_Pkts_per_s)).start()
        
        return {"action": "allow"}

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000)
