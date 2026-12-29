"""Alternative AI engine: rates the last 10 measurements of each flow with an LSTM network."""
from collections import OrderedDict, deque
import hashlib
import os
import pickle
import threading
import time

import numpy as np
import tensorflow as tf
import uvicorn

from inference_api import create_app

MODEL_PATH = "production_model.keras"
SCALER_PATH = "scaler.pkl"
# Loading a pickle file runs code from it, so only the file from this repository is accepted.
SCALER_SHA256 = "696ebfa090f916824af31426a69bde7c16a23743c2466bbcec1a5be2824d43f8"

print("[*] Loading the LSTM model and the scaler...")
model = tf.keras.models.load_model(MODEL_PATH)
with open(SCALER_PATH, "rb") as f:
    scaler_file = f.read()
if hashlib.sha256(scaler_file).hexdigest() != SCALER_SHA256:
    raise RuntimeError(f"{SCALER_PATH} is not the file from this repository")
scaler = pickle.loads(scaler_file)

THRESHOLD = 0.88  # Best value found when the model was trained
STEPS = 10

# The last measurements of each flow. Attackers can forge any number of source addresses, so
# the oldest flows are dropped instead of filling the memory.
MAX_FLOWS = 10000
# The controller measures every second. After this long silence it is a new connection, and the
# old measurements would delay the detection of a flood.
FORGET_SECONDS = 30
flow_buffer = OrderedDict()  # flow ID: (time of the last measurement, measurements)
flow_lock = threading.Lock()  # FastAPI runs requests in parallel threads, and they share flow_buffer


def score(flow_ids, inputs):
    now = time.monotonic()
    sequences = []
    with flow_lock:
        for flow_id, values in zip(flow_ids, scaler.transform(inputs)):
            last, steps = flow_buffer.pop(flow_id, (0, None))
            if steps is None or now - last > FORGET_SECONDS:
                steps = deque([values] * STEPS, maxlen=STEPS)  # The first measurement fills all steps
            else:
                steps.append(values)
            flow_buffer[flow_id] = (now, steps)
            if len(flow_buffer) > MAX_FLOWS:
                flow_buffer.popitem(last=False)
            sequences.append(list(steps))
    return model.predict(np.array(sequences), verbose=0)[:, 0]


# Start over with these flows. Their block ends after 60 seconds, and the old measurements of the
# attack would otherwise get normal traffic blocked again.
def forget(flow_ids):
    with flow_lock:
        for flow_id in flow_ids:
            flow_buffer.pop(flow_id, None)


app = create_app(score, THRESHOLD, os.environ.get("DASHBOARD_URL", "http://127.0.0.1:3001"), forget)

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000)
