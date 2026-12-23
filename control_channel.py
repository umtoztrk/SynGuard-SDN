"""What the SDN controller and the inference services share: the key and the fixed limits."""
import os
from pathlib import Path
import re


KEY = re.compile(r"[A-Za-z0-9_-]{32,128}")


def controller_key(env, env_file=None):
    key = env.get("CONTROLLER_API_KEY")
    others = {env.get("SERVICE_API_KEY"), env.get("JWT_SECRET")}
    if env_file is not None and env_file.is_file():
        # Treat .env as data. Compare literal keys without exporting any other setting.
        values = []
        for line in env_file.read_text(encoding="utf-8-sig").splitlines():
            name, sep, value = line.partition("=")
            if sep and name.strip() == "CONTROLLER_API_KEY":
                values.append(value.strip())
            elif sep and name.strip() in ("SERVICE_API_KEY", "JWT_SECRET"):
                others.add(value.strip().strip("'\""))
        if key is None and len(values) == 1:
            key = values[0]
    if not KEY.fullmatch(key or ""):
        raise RuntimeError("Set CONTROLLER_API_KEY to a new unquoted random key (see .env.example)")
    if key in others:
        raise RuntimeError("CONTROLLER_API_KEY must be separate from other secrets")
    return key


def host_key():
    return controller_key(os.environ, Path(__file__).with_name(".env"))


# Below this rate nothing can be a flood. The model is not reliable there: it rates single
# empty packets (less than one per second) as an attack, which got normal hosts blocked.
MIN_FLOOD_PKTS_PER_S = 10

# Above this rate everything is a flood. The model only knows floods of empty packets: with
# 20 bytes of content or with UDP, it allowed more than 100,000 packets per second. A download
# at full speed reached 21,000 in the Mininet lab.
MAX_NORMAL_PKTS_PER_S = 50000

# What the present model does: more small packets than this are a flood. Used only while the model does not answer.
SMALL_FLOOD_PKTS_PER_S = 16500

# Up to this average size a flow counts as "without content". The model was trained on flows
# whose size is exactly 0, but a SYN packet has 54 to 74 bytes on the wire. With the old limit of
# 70 bytes, ordinary SYN options or 1 % of large packets were enough to hide a flood.
SMALL_PACKET_BYTES = 128


def apply_limits(rate, model_says_attack):
    """The fixed limits overrule the model. Returns (is an attack, who decided)."""
    if rate < MIN_FLOOD_PKTS_PER_S:
        return False, f"Below {MIN_FLOOD_PKTS_PER_S} packets/s"
    if rate > MAX_NORMAL_PKTS_PER_S:
        return True, f"Above the fixed limit of {MAX_NORMAL_PKTS_PER_S} packets/s"
    return model_says_attack, "Model"
