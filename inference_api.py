"""The web API that both prediction services share: the caller check, the input rules, the decision
and the way to the dashboard. A service only adds its model."""
from ipaddress import IPv4Address
import os
import secrets
import time

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
import requests

from control_channel import SMALL_PACKET_BYTES, apply_limits, controller_key

MAX_FLOWS_PER_REQUEST = 1000


class FeatureSet(BaseModel):
    Flow_Pkts_per_s: float = Field(ge=0, allow_inf_nan=False)
    Flow_Byts_per_s: float = Field(ge=0, allow_inf_nan=False)
    Pkt_Size_Avg: float = Field(ge=0, allow_inf_nan=False)
    Flow_IAT_Mean: float = Field(ge=0, allow_inf_nan=False)

    def as_model_input(self):
        """The four values in the order and the units of the training data."""
        small = self.Pkt_Size_Avg < SMALL_PACKET_BYTES
        return [self.Flow_Pkts_per_s, 0.0 if small else self.Flow_Byts_per_s,
                0.0 if small else self.Pkt_Size_Avg, self.Flow_IAT_Mean * 1000000]


# The addresses are printed to the terminal, so free text (for example terminal escape codes) must
# not get through. IPv4 only, like the controller: an IPv6 address may carry any text after a "%".
class Flow(BaseModel):
    flow_id: str = Field(max_length=120)
    src_ip: IPv4Address
    dst_ip: IPv4Address
    features: FeatureSet


class Prediction(BaseModel):
    flows: list[Flow] = Field(max_length=MAX_FLOWS_PER_REQUEST)


# The dashboard backend checks the content. This service only passes it on.
class Report(BaseModel):
    measurements: list[dict] = Field(default=[], max_length=500)
    events: list[dict] = Field(default=[], max_length=100)
    controller: dict


def create_app(score, threshold, dashboard_url, forget=None):
    """score: takes flow IDs and model inputs, returns one attack probability per flow.
    forget: called with the IDs of the flows that were rated as an attack."""
    key = controller_key(os.environ).encode("ascii")
    # Proves to the dashboard backend that the results come from this service.
    service_key = os.environ.get("SERVICE_API_KEY")
    if len(service_key or "") < 32 or not service_key.isascii() or not service_key.isprintable():
        raise RuntimeError("SERVICE_API_KEY must have at least 32 characters. Use the same value as the Node.js backend, see .env.example")

    dashboard = requests.Session()
    dashboard.trust_env = False  # Results must not take a detour through a proxy
    dashboard.headers["X-Service-Key"] = service_key
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def authenticate(request, call_next):
        # Check the caller before FastAPI parses the request body or starts inference.
        if request.scope["path"] == "/health" and request.method == "GET":
            return JSONResponse({"status": "ok"})  # For Docker. It needs no key, because it tells nothing else.
        supplied = request.headers.getlist("X-Controller-Key")
        if len(supplied) != 1 or not secrets.compare_digest(supplied[0].encode("latin-1"), key):
            return JSONResponse({"detail": "Unauthorized"}, status_code=401)
        return await call_next(request)

    # All flows of a switch in one call: 500 rows take the model about as long as one.
    @app.post("/predict")
    def predict(data: Prediction):
        start = time.perf_counter()
        flows = data.flows
        scores = score([f.flow_id for f in flows], [f.features.as_model_input() for f in flows]) if flows else []
        decisions = []
        for flow, probability in zip(flows, scores, strict=True):
            rate = flow.features.Flow_Pkts_per_s
            attack, reason = apply_limits(rate, probability > threshold)
            # The probability stays what the model said, also if a fixed limit overrules it
            decisions.append({"action": "drop" if attack else "allow", "probability": float(probability), "reason": reason})
            if attack:
                print(f"[!] {flow.src_ip} -> {flow.dst_ip}: {rate:.0f} packets/s, model {probability:.1%} -> DROP ({reason})")
        if forget:
            forget([f.flow_id for f, d in zip(flows, decisions) if d["action"] == "drop"])
        print(f"[+] {len(flows)} flows rated in {(time.perf_counter() - start) * 1000:.1f} ms")
        return {"decisions": decisions}

    # The controller has no key for the dashboard. It gets the answer of the backend, so it knows
    # whether an incident is really stored and can send it again if not.
    @app.post("/report")
    def report(data: Report):
        try:
            answer = dashboard.post(f"{dashboard_url}/api/traffic-log", json=data.model_dump(), timeout=3,
                                    allow_redirects=False)
        except requests.RequestException as e:
            print(f"[!] The dashboard backend does not answer: {type(e).__name__}")
            return JSONResponse({"detail": "Dashboard not reachable"}, status_code=502)
        if answer.status_code != 200:  # A rejected key must be visible in the log
            print(f"[!] The dashboard backend answered {answer.status_code}: {answer.text[:200]!r}")
        # Only "invalid content" is final. Everything else may work on the next attempt.
        status = answer.status_code if answer.status_code in (200, 400) else 502
        return JSONResponse({"detail": "Stored" if status == 200 else "Not stored"}, status_code=status)

    return app
