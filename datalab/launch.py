"""Archive supervisor used by run.sh. Host Python 3.11+, standard library only."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import time
from uuid import uuid4

from datalab import archive, manifest, plan, preflight, versions
from telemetry.archive_paths import exclusive_json


def roots():
    primary = archive.root(os.environ["OUTPUT"], "primary")
    backup = archive.root(os.environ["ARCHIVE_BACKUP"], "backup")
    if primary.stat().st_dev == backup.stat().st_dev:
        raise ValueError("Use a backup on a separate device")
    return primary, backup


def settings(names):
    if not names or len(set(names)) != len(names):
        raise ValueError("Expected distinct plan IDs")
    versions.mitigation_mode(os.environ)
    for name in names:
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,95}", name):
            raise ValueError("Invalid plan name")
        versions.effective_plan(plan.plan_of(name), os.environ)
        if name.startswith("pf1-"):
            preflight.check_environment(os.environ)
            raise ValueError("PF1 is a frozen v1 reference, unavailable for v2 capture")
    if set(os.environ.get("TELEMETRY", "counters,record,features").split(",")) != {"counters", "record", "features"}:
        raise ValueError("Archive requires a complete telemetry stream")
    return roots()


def confirm_model(attempt, container, image, timeout=30):
    """Read only the existing loader's startup signal on the isolated local container.

    An image digest by itself proves neither loading nor a successful prediction.
    No HTTP probes and no logs or credentials are copied into the archive.
    """
    start = archive.read(attempt / "audit/start.json")
    if start["model_mode"] != "legacy" or start["images"]["ai"] != image:
        raise ValueError("AI image differs from the declared model")
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        output = subprocess.run(["docker", "logs", "--tail", "50", container],
                                capture_output=True, check=True, timeout=5)
        if b"[+] Model loaded successfully!" in output.stdout.splitlines():
            exclusive_json(attempt / "audit/model-load.json", versions.model_evidence(start))
            return
        time.sleep(0.25)
    raise TimeoutError("Model load not confirmed")


def capture(attempt, name, lab_source, log, codes):
    """Mount a single fresh attempt from the outset. Never take over named containers."""
    token = attempt.name
    key = secrets.token_hex(24)
    env = dict(os.environ, CONTROLLER_API_KEY="c" + key, SERVICE_API_KEY="s" + key,
               SYNGUARD_ATTEMPT_ID=token)

    def docker(step, *args, identify=False):
        result = subprocess.run(["docker", *args], env=env, stderr=log,
                                stdout=subprocess.PIPE if identify else log)
        codes[step] = result.returncode
        if result.returncode:
            raise RuntimeError(f"{step} exited {result.returncode}")
        if identify:
            identifier = result.stdout.decode("ascii").strip()
            if not re.fullmatch("[0-9a-f]{64}", identifier):
                raise ValueError("Missing container ID")
            return identifier

    with ExitStack() as owned:
        ai = docker("ai", "run", "-d", "--name", f"datalab-{token}-ai", "--network", "none",
                    "-e", "SERVICE_API_KEY", "-e", "CONTROLLER_API_KEY",
                    "-e", "DASHBOARD_URL=http://127.0.0.1:3001", env["SYNGUARD_AI_IMAGE"], identify=True)
        owned.callback(docker, "close_ai", "rm", "-f", ai)
        confirm_model(attempt, ai, env["SYNGUARD_AI_IMAGE"])
        variables = [arg for var in ("TELEMETRY", "MITIGATION", "SECONDS_OF_SESSION", "SWITCH_SETTINGS")
                     if var in env for arg in ("-e", var)]
        lab = docker("lab", "run", "-d", "--name", f"datalab-{token}", "--privileged",
                     "--network", "container:" + ai, "-v", "/lib/modules:/lib/modules:ro",
                     "-v", f"{lab_source}:/lab:ro", "-v", f"{attempt.as_posix()}:/attempt",
                     "-e", "CONTROLLER_API_KEY", "-e", "COMMIT", "-e", "IS_CHANGED", "-e", "PARALLEL",
                     "-e", "SYNGUARD_ATTEMPT_ID", *variables, "-e", "PYTHONDONTWRITEBYTECODE=1",
                     env["SYNGUARD_LAB_IMAGE"], "sleep", "infinity", identify=True)
        owned.callback(docker, "close_lab", "rm", "-f", lab)
        docker("modules", "exec", lab, "sh", "-c",
               "modprobe -a openvswitch sch_htb sch_netem nf_nat xt_MASQUERADE && mkdir -p /var/run/openvswitch")
        switch_on = env.get("SWITCH_SETTINGS", "on") != "off"
        options = ["-e", "MALLOC_ARENA_MAX=1"] if switch_on else []
        docker("switch", "exec", *options, lab, "/usr/share/openvswitch/scripts/ovs-ctl", "--system-id=random", "start")
        if switch_on:
            docker("settings", "exec", lab, "python", "switch_settings.py", "on")
        docker("session", "exec", lab, "/usr/bin/python3", "-m", "datalab.session", name, "/attempt/raw")


def derive(attempt, source, digest, log):
    target = str(uuid4())
    args = ["docker", "run", "--rm", "--network", "none", "-v", f"{source}:/lab:ro",
            "-v", f"{attempt.as_posix()}/raw:/raw:ro", "-v", f"{attempt.as_posix()}/derived:/derived",
            "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", f"SYNGUARD_ATTEMPT_ID={attempt.name}"]
    if "SECONDS_OF_SESSION" in os.environ:
        args.extend(["-e", "SECONDS_OF_SESSION"])
    result = subprocess.run([*args, "-e", "COMMIT", "-e", "IS_CHANGED", os.environ["SYNGUARD_LAB_IMAGE"],
                             "python", "-m", "datalab.build",
                             "/raw", "/derived/" + target, digest], stdout=log, stderr=log)
    return result.returncode


def record(primary, backup, name, source):
    threshold = int(os.environ.get("LEAST_FREE_GB", "20")) << 30
    if any(shutil.disk_usage(path).free < threshold for path in (primary, backup)):
        raise OSError("Insufficient free space")
    metadata = versions.metadata(Path(source), name, os.environ)
    with archive.reserve(primary, name, metadata=metadata) as attempt:
        print(f"{name}: {attempt.name}", flush=True)
        codes, outcome, digest = {}, "incomplete", None
        raw = attempt / "raw"
        try:
            with (attempt / "audit/session.log").open("xb", buffering=0) as log:
                try:
                    capture(attempt, name, source, log, codes)
                finally:
                    if raw.is_dir():
                        digest = manifest.seal(raw)
                archive.validate_raw(raw, attempt.name)
                codes["build"] = derive(attempt, source, digest, log)
                if codes["build"] == 0:
                    archive.validate_result(attempt, digest)
                outcome = {0: "accepted", 3: "rejected"}.get(codes["build"], "failed")
        except Exception as exc:
            outcome = "failed" if any(codes.values()) else "incomplete"
            exclusive_json(attempt / "audit/error.json", {"error_type": type(exc).__name__})
            print(f"{name}: {type(exc).__name__}: {exc}", file=sys.stderr)
        finally:
            archive.publish(attempt, backup, outcome, codes, digest)
        return archive.verify_pair(primary, backup, attempt.name) == "accepted"


def main(source, names):
    primary, backup = settings(names)
    if source == "--check":
        return 0
    with ThreadPoolExecutor(max_workers=int(os.environ.get("PARALLEL", "1"))) as pool:
        jobs = [pool.submit(record, primary, backup, name, source) for name in names]
        ok = True
        for name, job in zip(names, jobs):
            try:
                if not job.result():
                    ok = False
            except Exception as exc:
                print(f"{name}: {exc}", file=sys.stderr)
                ok = False
        return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2:]))
