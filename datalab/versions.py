"""Provenance for new recordings. No model, lab, network or table dependencies."""
from dataclasses import asdict
import hashlib
import json
import math
from pathlib import Path
import re

from datalab import plan
from datalab.networks import NETWORKS
from network_policy import policy_from
from telemetry import schema


TABLE_VERSION = "2.0.0"
VERSIONS = dict(table_version=TABLE_VERSION, feature_version=schema.FEATURE_VERSION,
                telemetry_version=str(schema.RECORDING_VERSION), label_version="1", plan_version=str(plan.PLAN_VERSION),
                policy_version="1")
MODEL_VERSION = "legacy-xgboost-1"
FILES = {
    "table": ("datalab/build.py", "telemetry/schema.py"),
    "feature": ("telemetry/schema.py", "telemetry/windows.py", "telemetry/counters.py",
                "telemetry/untracked.py", "telemetry/worker.py", "control_channel.py"),
    "label": ("datalab/labels.py", "datalab/coverage.py", "datalab/build.py"),
    "telemetry": ("telemetry/frames.py", "telemetry/recording.py", "telemetry/feed.py",
                  "telemetry/worker.py", "telemetry/poll_timing.py", "telemetry/poll_trace.py",
                  "telemetry/shutdown.py", "telemetry/openflow.py", "sdn_controller.py"),
    "plan": ("datalab/plan.py", "datalab/networks.py"),
    "policy": ("network_policy.py",),
}
AI_FILES = ("Dockerfile", "constraints.txt", "requirements.txt", "api_server_xgboost.py",
            "control_channel.py", "inference_api.py", "xgboost_model.json")
IMAGE_FILES = ("Dockerfile", "constraints.txt", "requirements-dataset.txt")
CONTEXTS = {"ai": AI_FILES, "image": IMAGE_FILES}
SHA = re.compile(r"[0-9a-f]{64}")
COMMIT = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
IMAGE = re.compile(r"sha256:[0-9a-f]{64}")


def _digest(value):
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return hashlib.sha256(encoded).hexdigest()


def _entry(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Expected a staged source file: {path}")
    data = path.read_bytes()
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def _lab(source):
    source = Path(source)
    # Match the explicit copy list in run.sh. Never scan an adjacent archive.
    return {path.relative_to(source).as_posix(): _entry(path)
            for pattern in ("*.py", "datalab/*.py", "telemetry/*.py", "datalab/preflight_catalog.json", "datalab/run.sh")
            for path in sorted(source.glob(pattern))}


def staged(source):
    """Inventory of the exact lab mount and the two isolated build contexts."""
    inventory = _lab(source)
    for folder, names in CONTEXTS.items():
        context = Path(source).parent / folder
        if context.exists():
            if context.is_symlink() or {p.name for p in context.iterdir()} != set(names):
                raise ValueError(f"Unexpected {folder} build context")
            inventory.update({f"{folder}/{name}": _entry(context / name) for name in names})
    return inventory


def effective_plan(resolved, env):
    seconds = float(env.get("SECONDS_OF_SESSION", resolved["seconds"]))
    if not math.isfinite(seconds) or seconds <= 0:
        raise ValueError("Invalid session duration")
    return dict(resolved, seconds=int(seconds) if seconds.is_integer() else seconds)


def mitigation_mode(env):
    """Translate the existing controller setting to the recording vocabulary."""
    mode = env.get("MITIGATION", "monitor")
    if mode not in ("monitor", "block"):
        raise ValueError("Invalid controller mitigation setting")
    return "enforce" if mode == "block" else "monitor"


def _component(inventory, component, **settings):
    names = FILES[component] if component != "model" else ["ai/" + name for name in AI_FILES]
    if not all(name in inventory for name in names):
        raise ValueError(f"Incomplete source inventory for {component}")
    return _digest({"files": {name: inventory[name] for name in names}, **settings})


def _build_fields(inventory):
    return dict(table_version=TABLE_VERSION, table_sha256=_component(inventory, "table"),
                feature_version=schema.FEATURE_VERSION, feature_fingerprint=schema.fingerprint(),
                feature_sha256=_component(inventory, "feature", settings=asdict(schema.SETTINGS),
                                          fingerprint=schema.fingerprint()),
                label_version=VERSIONS["label_version"], label_sha256=_component(inventory, "label"),
                source_inventory=inventory, source_sha256=_digest(inventory))


def build_metadata(source):
    """The builder can differ from the original recording's source."""
    return _build_fields(_lab(source))


def verify_builder(builder, context):
    """Initial acceptance must bind the table producer to the actual staged mount."""
    files = {name: row for name, row in context["source_inventory"].items()
             if not name.startswith(("ai/", "image/"))}
    if builder != _build_fields(files):
        raise ValueError("Table producer differs from the recorded lab source")


def model_evidence(context):
    return {name: context[name] for name in ("attempt_id", "model_sha256", "model_version")} | {
        "image_id": context["images"]["ai"], "loader_confirmed": True}


def _recording_fields(inventory, resolved, policy, images, mitigation):
    parsed = policy_from(policy)
    roles = sorted((switch, port, row.kind) for (switch, port), row in parsed.ports.items())
    if mitigation not in ("monitor", "enforce"):
        raise ValueError("Unknown mitigation mode")
    if type(resolved["plan_version"]) is not int or resolved["plan_version"] != plan.PLAN_VERSION:
        raise ValueError("Unknown plan version")
    if not isinstance(images, dict) or not images.keys() <= CONTEXTS.keys():
        raise ValueError("Unknown image metadata")
    for folder, names in CONTEXTS.items():
        present = {key for key in inventory if key.startswith(folder + "/")}
        if folder in images and (not isinstance(images[folder], str) or not IMAGE.fullmatch(images[folder])):
            raise ValueError("Expected an immutable image ID")
        if present != ({f"{folder}/{name}" for name in names} if folder in images else set()):
            raise ValueError("Image inventory mismatch")
    off = "ai" not in images
    return dict(**_build_fields(inventory),
                telemetry_version=VERSIONS["telemetry_version"], telemetry_sha256=_component(inventory, "telemetry"),
                plan_version=VERSIONS["plan_version"], plan_sha256=_component(inventory, "plan", resolved=resolved),
                policy_version=VERSIONS["policy_version"],
                policy_sha256=_component(inventory, "policy", policy=policy, roles=roles, mitigation=mitigation),
                model_mode="off" if off else "legacy", model_version=None if off else MODEL_VERSION,
                model_sha256=None if off else _component(inventory, "model"),
                model_version_reason=int(off), model_sha256_reason=int(off))


def metadata(source, name, env):
    """Generate audit/start.json fields before reservation. Do not load a model."""
    if name.startswith("pf1-"):
        raise ValueError("PF1 is a frozen v1 reference")
    resolved = effective_plan(plan.plan_of(name), env)
    policy = NETWORKS[resolved["network"]].policy()
    inventory = staged(source)
    mitigation = mitigation_mode(env)
    images = {folder: env[key] for folder, key in (("ai", "SYNGUARD_AI_IMAGE"), ("image", "SYNGUARD_LAB_IMAGE"))
              if key in env}
    if images and env.get("SYNGUARD_STAGE_SHA256") != _digest(inventory):
        raise ValueError("Staged sources changed after image preparation")
    if env.get("IS_CHANGED") not in ("", "yes"):
        raise ValueError("Unknown Git status")
    data = dict(_recording_fields(inventory, resolved, policy, images, mitigation),
                source_commit=env.get("COMMIT"), source_dirty=bool(env["IS_CHANGED"]), images=images,
                session_seconds=resolved["seconds"], mitigation_mode=mitigation, split="control", family_id=name)
    validate(data)
    return data


def validate(data):
    """Strict v2 reader. Return only the version fields carried by raw START."""
    if not isinstance(data, dict) or data.get("model_mode") not in ("off", "legacy"):
        raise ValueError("Unknown model mode")
    off = data["model_mode"] == "off"
    expected = dict(VERSIONS, model_mode=data["model_mode"], model_version=None if off else MODEL_VERSION,
                    model_version_reason=int(off), model_sha256_reason=int(off),
                    feature_fingerprint=schema.fingerprint())
    for key, value in expected.items():
        if key not in data or type(data[key]) is not type(value) or data[key] != value:
            raise ValueError(f"Unsupported or missing {key}")
    if type(data.get("source_dirty")) is not bool:
        raise ValueError("Missing source status")
    expected["source_dirty"] = data["source_dirty"]
    for key in ("source_commit", "source_sha256", "model_sha256", *(f"{name}_sha256" for name in FILES)):
        value = data.get(key)
        if off and key == "model_sha256":
            if key not in data or value is not None:
                raise ValueError("Model digest must be null in off mode")
        elif not isinstance(value, str) or not (COMMIT if key == "source_commit" else SHA).fullmatch(value):
            raise ValueError(f"Invalid {key}")
        expected[key] = value
    return expected


def verify(data, resolved, policy, source=None):
    """Recompute every component from archived inputs, optionally checking the mount too."""
    validate(data)
    inventory = data.get("source_inventory")
    if not isinstance(inventory, dict):
        raise ValueError("Missing source inventory")
    for name, row in inventory.items():
        if (not isinstance(name, str) or not isinstance(row, dict) or set(row) != {"bytes", "sha256"}
                or type(row["bytes"]) is not int or row["bytes"] < 0
                or not isinstance(row["sha256"], str) or not SHA.fullmatch(row["sha256"])):
            raise ValueError("Invalid source inventory")
    if source is not None and _lab(source) != {k: v for k, v in inventory.items() if not k.startswith(("ai/", "image/"))}:
        raise ValueError("Staged source mismatch")
    if (data.get("session_seconds") != resolved["seconds"] or data.get("split") != "control"
            or data.get("family_id") != resolved["session"] or resolved["session"].startswith("pf1-")
            or data.get("session_id", resolved["session"]) != resolved["session"]):
        raise ValueError("Plan mismatch")
    fields = _recording_fields(inventory, resolved, policy, data.get("images"), data.get("mitigation_mode"))
    if any(data.get(key) != value for key, value in fields.items()):
        raise ValueError("Version digest mismatch")


if __name__ == "__main__":
    import sys
    print(_digest(staged(sys.argv[1])))
