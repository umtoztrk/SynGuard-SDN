"""Keeps the memory of Open vSwitch small while somebody floods with random network cards. Changes neither a rule nor a decision of
the defense. The reasons and the measurements: docs/research/stage-3b/06_PERFORMANS_KARSILASTIRMASI.md

    sudo python3 switch_settings.py status
    sudo python3 switch_settings.py on [--restart] [--flow-limit 50000]
    sudo python3 switch_settings.py off [--restart]

MALLOC_ARENA_MAX   one pool of memory instead of eight per processor, so freed memory is used again. Works after a restart of Open vSwitch.
flow-limit         the most flows that Open vSwitch keeps in the kernel (its own default is 200,000). Works at once. Only with --flow-limit,
                   because it has a price: during such a flood in monitor mode, the slowest 1 % of the answers to an honest client came three
                   seconds later, and the memory was hardly smaller (178 instead of 183 MB). It is for computers with very little memory.

A restart interrupts everything that uses Open vSwitch on this computer. So it only happens with --restart, and not if there is a bridge a
moment before. What somebody else has set is left alone, by "on" and by "off": another flow-limit, another number of pools, and a file with
our name that is not exactly what this program writes. The result is 1 if something could not be done."""
import argparse
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile

# One switch of the policy has up to 10,000 rules (max_rules_per_switch), and a TCP conversation can need three flows in the kernel. Above the
# limit nothing is lost, but the switch has to look at packets itself: in the lab, 30,000 honest conversations with a limit of 20,000 took 3.6
# times the processor time.
LEAST_FLOW_LIMIT = 30000
POOLS = "MALLOC_ARENA_MAX"
OURS = "external_ids:synguard-flow-limit"
SERVICE = "ovs-vswitchd.service"
DROP_IN = Path("/etc/systemd/system") / f"{SERVICE}.d" / "synguard.conf"
# Whoever changes this text has to know the old one as well, because a file is only ours if it is exactly this
TEXT = f"# From switch_settings.py of SynGuard. Remove it with: switch_settings.py off\n[Service]\nEnvironment={POOLS}=1\n"
PROCESS = Path("/var/run/openvswitch/ovs-vswitchd.pid")
SECONDS = 60


def run(*command):
    return subprocess.run(command, check=True, capture_output=True, text=True, timeout=SECONDS).stdout


def vsctl(*arguments):
    return run("ovs-vsctl", "--timeout=10", *arguments).strip().strip('"')


def flow_limit():
    """The limit that is set, and the one that this program has set. Empty texts if there is none."""
    return [vsctl("--if-exists", "get", "Open_vSwitch", ".", name) for name in ("other_config:flow-limit", OURS)]


def change_limit(limit, ours, say, *change):
    """Check the limit and ownership marker in the same bounded transaction as the change."""
    if any(value and not re.fullmatch("[0-9]+", value) for value in (limit, ours)):
        say("[!] Unexpected flow-limit or ownership marker. Both stay as they are.")
        return False
    # A missing map entry is the empty set in an ovs-vsctl set comparison.
    try:
        vsctl("wait-until", "Open_vSwitch", ".", "other_config:flow-limit{=}" + (limit or "[]"),
              OURS + "{=}" + (ours or "[]"), "--", *change)
    except subprocess.CalledProcessError:
        if flow_limit() == [limit, ours]:
            raise  # A database error must still reach the caller.
        say("[!] The flow-limit or its ownership changed meanwhile. The change was not confirmed.")
        return False
    return True


def running_pools():
    """What the running Open vSwitch was started with: a number, an empty text for its own default, None if that cannot be seen."""
    try:
        content = Path(f"/proc/{int(PROCESS.read_text(encoding='ascii'))}/environ").read_bytes().decode(errors="replace")
    except (OSError, ValueError):
        return None
    found = re.search(rf"(?:^|\0){POOLS}=([^\0]*)", content)
    return found[1] if found else ""


def next_pools():
    """The same for its next start as a service, whoever has set it. systemd knows which of its files wins. Files with variables come after
    all of them."""
    found, files = "", []
    for line in run("systemctl", "show", SERVICE, "--property=Environment,EnvironmentFiles,NeedDaemonReload").splitlines():
        name, _, value = line.partition("=")
        if name == "NeedDaemonReload" and value == "yes":
            return None  # Somebody has changed a file, and systemd does not know it yet
        if name == "Environment":
            try:
                words = shlex.split(value)
            except ValueError:  # systemd has a few more ways to quote
                words = value.split()
            found = dict(word.partition("=")[::2] for word in words).get(POOLS, found)
        elif name == "EnvironmentFiles":
            files.append(value.rsplit(" (", 1)[0])
    for file in files:
        try:
            lines = re.findall(rf"^\s*{POOLS}=(.*?)\s*$", Path(file).read_text(encoding="utf-8", errors="replace"), re.M)
        except OSError:
            continue
        found = lines[-1].strip("\"'") if lines else found
    return found


def has_service():
    # Not "systemctl cat": it fails as long as systemd does not know that a file was deleted
    try:
        return shutil.which("systemctl") is not None and "LoadState=loaded" in run("systemctl", "show", SERVICE, "--property=LoadState").split()
    except subprocess.CalledProcessError:  # systemd is installed, but does not run
        return False


def file_state(path, expected=None):
    """Identify the file, including replacements that happen to have the same text."""
    try:
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_size != len(TEXT.encode()) or
                (expected is not None and not os.path.samestat(info, expected))):
            return "somebody else", None
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        with os.fdopen(os.open(path, flags), "rb") as file:
            if os.path.samestat(info, os.fstat(file.fileno())) and file.read(info.st_size + 1) == TEXT.encode():
                return "SynGuard", info
    except FileNotFoundError:
        return "none", None
    return "somebody else", None


def whose_file():
    return file_state(DROP_IN)[0]


def write_file():
    """Return the identity of our file, or None if another file arrived first."""
    if not DROP_IN.parent.exists():
        DROP_IN.parent.mkdir(parents=True)
        DROP_IN.parent.chmod(0o755)
    number, name = tempfile.mkstemp(prefix=".synguard-", dir=DROP_IN.parent)
    try:
        with os.fdopen(number, "wb") as file:
            file.write(TEXT.encode())
            file.flush()
            os.fsync(file.fileno())
        os.chmod(name, 0o644)
        created = os.stat(name)
        os.link(name, DROP_IN)  # Unlike a rename, this never replaces a file
    except FileExistsError:
        return None
    finally:
        os.unlink(name)
    return created


def remove_own_file(expected, say):
    """Move into a private directory first. A check followed by unlink at the public path could delete a replacement."""
    if file_state(DROP_IN, expected)[0] != "SynGuard":
        say(f"[!] {DROP_IN} changed meanwhile. Nothing was removed.")
        return False
    folder = Path(tempfile.mkdtemp(prefix=".synguard-", dir=DROP_IN.parent))
    held = folder / DROP_IN.name
    try:
        try:
            os.rename(DROP_IN, held)
        except FileNotFoundError:
            say(f"[!] {DROP_IN} disappeared meanwhile.")
            return False
        try:
            if file_state(held, expected)[0] == "SynGuard":
                held.unlink()
                if not os.path.lexists(DROP_IN):
                    return True
                say(f"[!] Another file appeared at {DROP_IN}. It stays.")
                return False
        except OSError:
            # A file that we cannot verify must be preserved too.
            pass
        try:
            os.link(held, DROP_IN, follow_symlinks=False)  # Never overwrite a newer change
        except OSError as e:
            say(f"[!] Could not restore {DROP_IN}: {e}. The other file is preserved at {held}.")
            return False
        held.unlink()
        say(f"[!] {DROP_IN} changed during removal. The changed file was restored.")
        return False
    finally:
        try:
            folder.rmdir()  # Never recursively remove a directory holding somebody else's file
        except OSError:
            pass


def status():
    limit, ours = flow_limit()
    name = lambda pools: "unknown" if pools is None else pools or "default"
    return {"flow-limit": limit or "default (200000)", "set by": "SynGuard" if limit and limit == ours else "somebody else" if limit else "",
            "now": name(running_pools()), "at the next start": name(next_pools() if has_service() else None), "file": whose_file()}


def restart(say):
    """Starts Open vSwitch with other pools, if nobody uses it."""
    bridges = vsctl("list-br").split()
    if bridges:
        say(f"[!] Open vSwitch was not restarted: it is in use ({', '.join(bridges[:5])}). The change of {POOLS} works after its next start.")
        return
    run("systemctl", "restart", SERVICE)


def turn_on(may_restart=False, say=print, wanted=None):
    """Returns whether everything that was wanted is done, or will be with the next start of Open vSwitch."""
    limit, ours = flow_limit()
    is_done = True
    if wanted is None:
        pass  # Also if an earlier call has set one, see status. "off" removes it
    elif limit and limit != ours:
        say(f"[!] flow-limit is already {limit}. It was not set by this program and stays.")
        is_done = False
    elif not change_limit(limit, ours, say, "set", "Open_vSwitch", ".", f"other_config:flow-limit={wanted}", f"{OURS}={wanted}"):
        return False
    if not has_service():
        if running_pools() != "1":
            say(f"[!] Open vSwitch is not a service here. Start it with {POOLS}=1 in its environment.")
        return is_done and running_pools() == "1"
    owner, original = file_state(DROP_IN)
    created = None
    if owner == "none":
        run("systemctl", "daemon-reload")  # Somebody may have written a file that systemd does not know yet
        others = next_pools()
        if others is None:
            say(f"[!] The next setting of {POOLS} is unknown. No file was installed.")
            return False
        if others and others != "1":
            say(f"[!] {POOLS} is already {others} in another file of {SERVICE}. It was not set by this program and stays.")
            return False
        if not others:
            created = write_file()
            owner = "SynGuard" if created else "somebody else"
    if owner == "somebody else":
        say(f"[!] {DROP_IN} is not what this program writes. It stays as it is, and {POOLS} is not changed.")
        return False
    run("systemctl", "daemon-reload")  # Also if the file was there: the last call may have ended before this
    following = next_pools()
    if following != "1":
        say(f"[!] The next setting of {POOLS} for {SERVICE} is {following or 'unknown or unset'}.")
        if created and remove_own_file(created, say):
            run("systemctl", "daemon-reload")
        return False
    if owner == "SynGuard" and file_state(DROP_IN, created or original)[0] != "SynGuard":
        say(f"[!] {DROP_IN} changed during installation. It stays as it is.")
        return False
    if running_pools() != "1":
        if may_restart:
            restart(say)
        else:
            say(f"[*] {POOLS}=1 works after the next restart of Open vSwitch.")
    return is_done


def turn_off(may_restart=False, say=print):
    """Undoes what turn_on has done, and nothing else. Returns whether everything is as it was, or will be with the next start."""
    problem, is_done = None, True
    try:
        limit, ours = flow_limit()
        ours_to_remove = ("remove", "Open_vSwitch", ".", "external_ids", "synguard-flow-limit")
        if ours:
            if limit == ours:
                change = ("remove", "Open_vSwitch", ".", "other_config", "flow-limit", "--", *ours_to_remove)
            else:
                say(f"[!] flow-limit was changed to {limit or 'the default'} meanwhile and stays.")
                change = ours_to_remove
            if not change_limit(limit, ours, say, *change):
                return False
    except (OSError, subprocess.SubprocessError) as e:
        problem = e  # The file does not need the database
    owner, original = file_state(DROP_IN)
    if owner == "somebody else":
        say(f"[!] {DROP_IN} is not what this program has written. It stays as it is.")
        is_done = False
    elif owner == "SynGuard":
        is_done = remove_own_file(original, say)
        if is_done:
            try:
                DROP_IN.parent.rmdir()
            except OSError:
                pass  # There are other files
    if has_service() and is_done:
        if owner == "SynGuard" or running_pools() == "1":
            run("systemctl", "daemon-reload")
        # Also without a file: the restart of the last call may have had to wait
        if running_pools() == "1":
            following = next_pools()
            if following is None:
                say(f"[!] The next setting of {POOLS} is unknown. Open vSwitch was not restarted.")
                is_done = False
            elif following != "1" and may_restart and not problem:
                restart(say)
            elif following != "1":
                say("[*] The memory pools are as before after the next restart of Open vSwitch.")
    if problem:
        raise problem
    return is_done


def main(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("what", choices=("status", "on", "off"))
    parser.add_argument("--restart", action="store_true")
    parser.add_argument("--flow-limit", type=int)
    options = parser.parse_args(arguments)
    if options.flow_limit is not None and (options.what != "on" or options.flow_limit < LEAST_FLOW_LIMIT):
        parser.error(f"--flow-limit belongs to \"on\" and must be at least {LEAST_FLOW_LIMIT}: one switch of the policy can need so many flows")
    try:
        is_done = turn_on(options.restart, wanted=options.flow_limit) if options.what == "on" else turn_off(options.restart) if options.what == "off" else True
        print("Open vSwitch: " + ", ".join(f"{name}: {value}" for name, value in status().items() if value))
    except (OSError, subprocess.SubprocessError) as e:
        print(f"[!] The settings of Open vSwitch were not changed completely: {(getattr(e, 'stderr', '') or str(e)).strip()}", file=sys.stderr)
        return 1
    return 0 if is_done else 1


if __name__ == "__main__":
    sys.exit(main())
