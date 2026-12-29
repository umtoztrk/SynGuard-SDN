"""How long do the present models take for an answer? Nothing is trained. The service runs on this computer only, with keys for this test.

inference_cost.py <production_model.keras>      (from the folder of the repository, takes about a minute)
"""
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import time

import numpy as np
import pandas as pd
import requests
import xgboost as xgb

from lstm_check import Lstm

ROOT = Path(__file__).resolve().parents[4]
COLUMNS = ["Flow Pkts/s", "Flow Byts/s", "Pkt Size Avg", "Flow IAT Mean"]


def measure(name, rows, work, times):
    for _ in range(5):
        work()
    values = []
    for _ in range(times):
        start = time.perf_counter()
        work()
        values.append((time.perf_counter() - start) * 1000)
    p50, p95, p99 = np.percentile(values, [50, 95, 99])
    print(f"   {name:<52} {rows:>5} {p50:>9.3f} {p95:>9.3f} {p99:>9.3f} {rows / p50 * 1000:>14,.0f}")


def flows(n, random):
    rate = 10 ** random.uniform(0, 5, n)
    size = random.choice([60.0, 400.0, 1400.0], n)
    small = size < 128
    return np.column_stack([rate, np.where(small, 0, rate * size), np.where(small, 0, size), 1e6 / rate]).astype(np.float32), rate, size


def main():
    random = np.random.default_rng(0)
    model = xgb.XGBClassifier()
    model.load_model(ROOT / "xgboost_model.json")
    booster = model.get_booster()
    one = xgb.Booster({"nthread": 1})
    one.load_model(ROOT / "xgboost_model.json")
    lstm = Lstm(sys.argv[1])
    print(f"files: xgboost_model.json {(ROOT / 'xgboost_model.json').stat().st_size / 1024:.0f} KB, production_model.keras {os.path.getsize(sys.argv[1]) / 1024:.0f} KB")
    print(f"   {'milliseconds':<52} {'flows':>5} {'p50':>9} {'p95':>9} {'p99':>9} {'flows/s (p50)':>14}")
    for n in (1, 10, 100, 500):
        inputs, rate, size = flows(n, random)
        listed = inputs.tolist()
        measure("the rule: small and more than 16,529 packets/s", n, lambda r=rate.tolist(), s=size.tolist(): [a > 16529 and b < 128 for a, b in zip(r, s)], 400)
        measure("XGBoost as in the service (DataFrame)", n, lambda i=listed: model.predict_proba(pd.DataFrame(i, columns=COLUMNS))[:, 1], 200)
        measure("XGBoost directly", n, lambda i=inputs: booster.inplace_predict(i), 300)
        measure("XGBoost directly, one thread", n, lambda i=inputs: one.inplace_predict(i), 300)
        measure("LSTM, own NumPy version, not TensorFlow", n, lambda i=np.repeat(inputs[:, None] / 1e6, 10, axis=1): lstm.predict(i), 30)

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    key = secrets.token_urlsafe(40)
    service = subprocess.Popen([sys.executable, "-m", "uvicorn", "api_server_xgboost:app", "--host", "127.0.0.1", "--port", str(port), "--log-level", "warning"], cwd=ROOT,
                               stdout=subprocess.DEVNULL, env={**os.environ, "CONTROLLER_API_KEY": key, "SERVICE_API_KEY": secrets.token_urlsafe(40), "PYTHONDONTWRITEBYTECODE": "1"})
    try:
        session = requests.Session()
        session.trust_env = False
        session.headers["X-Controller-Key"] = key
        for _ in range(100):
            try:
                if session.get(f"http://127.0.0.1:{port}/health", timeout=1).ok:
                    break
            except requests.RequestException:
                time.sleep(0.2)
        for n in (1, 10, 100, 500):
            _, rate, size = flows(n, random)
            body = {"flows": [{"flow_id": f"1:{i}", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "features": {
                "Flow_Pkts_per_s": float(r), "Flow_Byts_per_s": float(r * s), "Pkt_Size_Avg": float(s), "Flow_IAT_Mean": float(1 / r)}} for i, (r, s) in enumerate(zip(rate, size))]}
            assert len(session.post(f"http://127.0.0.1:{port}/predict", json=body, timeout=5).json()["decisions"]) == n
            measure("the whole service: HTTP, checks, XGBoost", n, lambda b=body: session.post(f"http://127.0.0.1:{port}/predict", json=b, timeout=5).json(), 150)
    finally:
        service.terminate()
        service.wait(10)


if __name__ == "__main__":
    main()
