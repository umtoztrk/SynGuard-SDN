"""Keeps the memory of Open vSwitch small while somebody floods with random network cards. Changes neither a rule nor a decision of
the defense. The reasons and the measurements: docs/research/stage-3b/06_PERFORMANS_KARSILASTIRMASI.md

    sudo python3 switch_settings.py status
    sudo python3 switch_settings.py on [--restart] [--flow-limit 50000]
    sudo python3 switch_settings.py off [--restart]

MALLOC_ARENA_MAX   one pool of memory instead of eight per processor, so freed memory is used again. Works after a restart of Open vSwitch.
flow-limit         the most flows that Open vSwitch keeps in the kernel (its own default is 200,000). Works at once. Only with --flow-limit,
                   because it has a price: during such a flood in monitor mode, the slowest 1 % of the answers to an honest client came three
                   seconds later, and the memory was hardly smaller (178 instead of 183 MB). It is for computers with very little memory.

A restart interrupts everything that uses Open vSwitch on this computer. So it only happens with --restart, and never while there is a bridge.
A flow-limit that somebody else has set is left alone, by "on" and by "off"."""
import argparse
from pathlib import Path
import re
import shutil
import subprocess
import sys

# One switch of the policy has up to 10,000 rules (max_rules_per_switch), and a TCP conversation can need three flows in the kernel. Above the
# limit nothing is lost, but the switch has to look at packets itself: in the lab, 30,000 honest conversations with a limit of 20,000 took 3.6
# times the processor time.
LEAST_FLOW_LIMIT = 30000
POOLS = "MALLOC_ARENA_MAX"
OURS = "external_ids:synguard-flow-limit"
SERVICE = "ovs-vswitchd.service"
DROP_IN = Path("/etc/systemd/system") / f"{SERVICE}.d" / "synguard.conf"
PROCESS = Path("/var/run/openvswitch/ovs-vswitchd.pid")


def vsctl(*arguments):
    return subprocess.run(["ovs-vsctl", "--timeout=10", *arguments], check=True, capture_output=True, text=True).stdout.strip().strip('"')


def flow_limit():
    """The limit that is set, and the one that this program has set. Empty texts if there is none."""
    return [vsctl("--if-exists", "get", "Open_vSwitch", ".", name) for name in ("other_config:flow-limit", OURS)]


def running_pools():
    """What the running Open vSwitch was started with. None if that cannot be seen."""
    try:
        content = Path(f"/proc/{int(PROCESS.read_text(encoding='ascii'))}/environ").read_bytes().decode(errors="replace")
    except (OSError, ValueError):
        return None
    found = re.search(rf"(?:^|\0){POOLS}=([^\0]*)", content)
    return found[1] if found else ""


def has_service():
    return shutil.which("systemctl") is not None and subprocess.run(["systemctl", "cat", SERVICE], capture_output=True).returncode == 0


def status():
    limit, ours = flow_limit()
    pools = running_pools()
    return {"flow-limit": limit or "default (200000)", "set by": "SynGuard" if limit and limit == ours else "somebody else" if limit else "",
            POOLS: "unknown" if pools is None else pools or "default", "after the next start": "1" if DROP_IN.exists() else "as now"}


def restart(say):
    bridges = vsctl("list-br").split()
    if bridges:
        say(f"[!] Open vSwitch was not restarted: it is in use ({', '.join(bridges[:5])}). {POOLS} works after the next restart.")
        return False
    subprocess.run(["systemctl", "restart", SERVICE], check=True)
    return True


def turn_on(may_restart=False, say=print, wanted=None):
    limit, ours = flow_limit()
    if wanted is None:
        pass
    elif limit and limit != ours:
        say(f"[!] flow-limit is already {limit}. It was not set by this program and stays.")
    else:
        vsctl("set", "Open_vSwitch", ".", f"other_config:flow-limit={wanted}", f"{OURS}={wanted}")
    if running_pools() == "1":
        return
    if not has_service():
        say(f"[!] Open vSwitch is not a service here. Start it with {POOLS}=1 in its environment.")
        return
    DROP_IN.parent.mkdir(parents=True, exist_ok=True)
    DROP_IN.write_text(f"# From switch_settings.py of SynGuard. Remove it with: switch_settings.py off\n[Service]\nEnvironment={POOLS}=1\n", encoding="ascii")
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    if not may_restart:
        say(f"[*] {POOLS}=1 works after the next restart of Open vSwitch.")
    else:
        restart(say)


def turn_off(may_restart=False, say=print):
    limit, ours = flow_limit()
    if ours:
        if limit == ours:
            vsctl("remove", "Open_vSwitch", ".", "other_config", "flow-limit")
        else:
            say(f"[!] flow-limit was changed to {limit or 'the default'} meanwhile and stays.")
        vsctl("remove", "Open_vSwitch", ".", "external_ids", "synguard-flow-limit")
    if DROP_IN.exists():
        DROP_IN.unlink()
        if not any(DROP_IN.parent.iterdir()):
            DROP_IN.parent.rmdir()
        subprocess.run(["systemctl", "daemon-reload"], check=True)
        if may_restart:
            restart(say)
        else:
            say("[*] The memory pools are as before after the next restart of Open vSwitch.")


def main(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("what", choices=("status", "on", "off"))
    parser.add_argument("--restart", action="store_true")
    parser.add_argument("--flow-limit", type=int)
    options = parser.parse_args(arguments)
    if options.flow_limit is not None and (options.what != "on" or options.flow_limit < LEAST_FLOW_LIMIT):
        parser.error(f"--flow-limit belongs to \"on\" and must be at least {LEAST_FLOW_LIMIT}: one switch of the policy can need so many flows")
    try:
        if options.what != "status":
            if options.what == "on":
                turn_on(options.restart, wanted=options.flow_limit)
            else:
                turn_off(options.restart)
        print("Open vSwitch: " + ", ".join(f"{name}: {value}" for name, value in status().items() if value))
    except (OSError, subprocess.CalledProcessError) as e:
        print(f"[!] The settings of Open vSwitch were not changed completely: {(getattr(e, 'stderr', '') or str(e)).strip()}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
