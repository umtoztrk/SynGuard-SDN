"""The settings of Open vSwitch: they can be undone, leave those of others alone, and never interrupt a bridge."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import switch_settings
from network_policy import Policy


class Computer:
    """Open vSwitch and systemd, as far as the program uses them. others: what other files of the service say about the pools, and whether
    they are read before or after ours. file: an EnvironmentFile of the service."""
    def __init__(self, limit="", bridges="", has_service=True, pools="", others="", wins=False, file=None):
        self.values = {"other_config:flow-limit": limit, switch_settings.OURS: ""}
        self.bridges, self.has_service, self.pools, self.commands, self.said = bridges, has_service, pools, [], []
        self.others, self.wins, self.file, self.broken, self.is_loaded = others, wins, file, set(), True
        self.loaded = None

    def environment(self):
        """What systemd would find in the files now."""
        ours = "1" if switch_settings.DROP_IN.is_file() and "\nEnvironment=MALLOC_ARENA_MAX=1" in switch_settings.DROP_IN.read_text(encoding="utf-8") else ""
        return self.others if self.others and (self.wins or not ours) else ours

    def run(self, command, **options):
        assert options.get("timeout"), command  # Nothing may wait for ever, start.sh waits for this program
        self.commands.append(" ".join(command))
        output, code = "", 0
        for broken in self.broken:
            if broken in self.commands[-1]:
                raise subprocess.CalledProcessError(1, command, stderr=f"{broken} is broken")
        if command[0] == "ovs-vsctl":
            for part in " ".join(word for word in command[1:] if not word.startswith("--timeout")).split(" -- "):
                what, *rest = [word for word in part.split() if not word.startswith("--")]
                if what == "get":
                    output = self.values[rest[-1]] and f'"{self.values[rest[-1]]}"\n'
                elif what == "wait-until":
                    for condition in rest[2:]:
                        name, value = condition.split("{=}")
                        if (self.values[name] or "[]") != value:
                            raise subprocess.CalledProcessError(1, command, stderr="condition did not match")
                elif what == "set":
                    self.values |= dict(word.split("=") for word in rest[2:])
                elif what == "remove":
                    self.values[":".join(rest[2:])] = ""
                elif what == "list-br":
                    output = self.bridges
        elif "--property=LoadState" in command:
            output = f"LoadState={'loaded' if self.has_service else 'not-found'}\n"
        elif command[1] == "daemon-reload":
            self.loaded = self.environment()
        elif command[1] == "show":
            loaded = self.environment() if self.loaded is None and not switch_settings.DROP_IN.exists() else self.others if self.loaded is None else self.loaded
            output = f"Environment=HOME=/var/run/openvswitch{' MALLOC_ARENA_MAX=' + loaded if loaded else ''}\nEnvironmentFiles={self.file} (ignore_errors=yes)\nNeedDaemonReload={'no' if loaded == self.environment() else 'yes'}\n"
        elif command[1] == "restart":
            self.pools = switch_settings.next_pools()
        return subprocess.CompletedProcess(command, code, output, "")

    @property
    def restarts(self):
        return sum(command.startswith("systemctl restart") for command in self.commands)

    def on(self, *options, **more):
        return switch_settings.turn_on(*options, say=self.said.append, **more)

    def off(self, *options):
        return switch_settings.turn_off(*options, say=self.said.append)


class Settings(unittest.TestCase):
    def start(self, **state):
        self.doCleanups()  # A test can start several times
        computer, folder = Computer(**state), tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        for name, value in (("DROP_IN", self.folder / "ovs.d" / "synguard.conf"), ("running_pools", lambda: computer.pools)):
            patch = mock.patch.object(switch_settings, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        for target, value in (("subprocess.run", computer.run), ("shutil.which", lambda name: "/bin/" + name)):
            patch = mock.patch(f"switch_settings.{target}", value)
            patch.start()
            self.addCleanup(patch.stop)
        return computer

    def test_on_and_off_again(self):
        computer = self.start()
        before = dict(computer.values)
        switch_settings.turn_on(True, computer.said.append)
        self.assertEqual((computer.values, computer.pools, computer.restarts), (before, "1", 1))  # The flow-limit has a price for honest users
        switch_settings.turn_on(True, computer.said.append, 50000)
        self.assertEqual(computer.values["other_config:flow-limit"], "50000")
        self.assertIn("Environment=MALLOC_ARENA_MAX=1", switch_settings.DROP_IN.read_text(encoding="ascii"))
        switch_settings.turn_on(True, computer.said.append)  # Once more changes nothing and does not interrupt anybody
        self.assertEqual(computer.restarts, 1)
        switch_settings.turn_off(True, computer.said.append)
        self.assertEqual((computer.values, computer.pools, computer.restarts), (before, "", 2))
        self.assertEqual(list(self.folder.iterdir()), [])
        self.assertEqual(computer.said, [])

    def test_a_bridge_is_never_interrupted(self):
        computer = self.start(bridges="br-int\nbr-ex\n")
        switch_settings.turn_on(True, computer.said.append)
        switch_settings.turn_off(True, computer.said.append)
        self.assertEqual(computer.restarts, 0)
        self.assertIn("br-int", computer.said[0])

    def test_nobody_is_interrupted_without_being_asked(self):
        computer = self.start()
        switch_settings.turn_on(say=computer.said.append)
        switch_settings.turn_off(say=computer.said.append)
        self.assertEqual((computer.restarts, len(computer.said)), (0, 1))  # Nothing is owed after "off", because it still runs as before
        self.assertEqual(switch_settings.status()["at the next start"], "default")

    def test_a_limit_of_somebody_else_stays(self):
        computer = self.start(limit="70000")
        switch_settings.turn_on(say=computer.said.append, wanted=50000)
        self.assertEqual(switch_settings.status()["set by"], "somebody else")
        switch_settings.turn_off(say=computer.said.append)
        self.assertEqual(computer.values["other_config:flow-limit"], "70000")

    def test_a_limit_that_somebody_has_changed_since_stays(self):
        computer = self.start()
        switch_settings.turn_on(say=computer.said.append, wanted=50000)
        computer.values["other_config:flow-limit"] = "90000"
        switch_settings.turn_off(say=computer.said.append)
        self.assertEqual(computer.values, {"other_config:flow-limit": "90000", switch_settings.OURS: ""})

    def race(self, computer, key, value):
        """A change in the database after the read but before the write."""
        original = switch_settings.vsctl
        def late(*arguments):
            if "set" in arguments or "remove" in arguments:
                computer.values[key] = value
            return original(*arguments)
        return mock.patch.object(switch_settings, "vsctl", late)

    def test_a_limit_arrives_just_before_setting_ours(self):
        computer = self.start()
        with self.race(computer, "other_config:flow-limit", "70000"):
            result = computer.on(True, wanted=50000)
        self.assertEqual(computer.values, {"other_config:flow-limit": "70000", switch_settings.OURS: ""})
        self.assertFalse(result)
        self.assertEqual(computer.restarts, 0)

    def test_a_limit_changes_just_before_removal(self):
        computer = self.start()
        self.assertTrue(computer.on(wanted=50000))
        with self.race(computer, "other_config:flow-limit", "70000"):
            result = computer.off(True)
        self.assertEqual(computer.values["other_config:flow-limit"], "70000")
        self.assertFalse(result)
        self.assertEqual(computer.restarts, 0)

    def test_the_ownership_marker_changes_just_before_removal(self):
        computer = self.start()
        self.assertTrue(computer.on(wanted=50000))
        with self.race(computer, switch_settings.OURS, "70000"):
            result = computer.off(True)
        self.assertEqual(computer.values, {"other_config:flow-limit": "50000", switch_settings.OURS: "70000"})
        self.assertFalse(result)

    def test_a_database_error_is_not_mistaken_for_a_concurrent_change(self):
        computer = self.start()
        computer.broken.add("wait-until")
        with self.assertRaises(subprocess.CalledProcessError):
            computer.on(True, wanted=50000)
        self.assertEqual(computer.restarts, 0)
        self.assertFalse(switch_settings.DROP_IN.exists())

    def test_invalid_ownership_marker_is_not_used_as_a_condition(self):
        computer = self.start()
        computer.values[switch_settings.OURS] = "not a number"
        before = computer.values.copy()
        self.assertFalse(computer.off(True))
        self.assertFalse(computer.on(True, wanted=50000))
        self.assertEqual(computer.values, before)
        self.assertEqual(computer.restarts, 0)

    def test_without_a_service(self):
        computer = self.start(has_service=False)
        switch_settings.turn_on(True, computer.said.append)
        self.assertEqual(computer.restarts, 0)
        self.assertFalse(switch_settings.DROP_IN.exists())
        self.assertIn("MALLOC_ARENA_MAX=1", computer.said[0])

    def test_an_error_is_no_silent_success(self):
        with mock.patch("switch_settings.subprocess.run", side_effect=FileNotFoundError("ovs-vsctl")), mock.patch("sys.stderr"):
            self.assertEqual(switch_settings.main(["on"]), 1)

    def test_a_full_switch_of_the_policy_stays_below_the_limit(self):
        """Up to three flows in the kernel for each rule: connection attempts, refusals and everything else are counted by different rules."""
        self.assertLessEqual(3 * Policy.__dataclass_fields__["max_rules"].default, switch_settings.LEAST_FLOW_LIMIT)
        with mock.patch("sys.stderr"), self.assertRaises(SystemExit):
            switch_settings.main(["on", "--flow-limit", "20000"])


    FOREIGN = {"another file": "[Service]\nLimitNOFILE=99\n", "ours with something below": switch_settings.TEXT + "LimitNOFILE=99\n", "ours with another number": switch_settings.TEXT.replace("=1", "=2"), "empty": ""}

    def write(self, text):
        switch_settings.DROP_IN.parent.mkdir(exist_ok=True)
        switch_settings.DROP_IN.write_bytes(text.encode())

    def test_a_file_of_the_user_is_never_changed(self):
        for name, text in self.FOREIGN.items():
            for bridges in ("", "br-int"):
                with self.subTest(name, bridges=bridges):
                    computer = self.start(bridges=bridges)
                    self.write(text)
                    for step in (computer.on, computer.off, computer.on, computer.off):
                        self.assertFalse(step(True))
                        self.assertEqual(switch_settings.DROP_IN.read_bytes(), text.encode())
                    self.assertEqual(computer.restarts, 0)
                    self.assertIn("synguard.conf", computer.said[0])
                    self.assertEqual(switch_settings.status()["file"], "somebody else")

    def test_a_change_after_on_stays(self):
        computer = self.start()
        self.assertTrue(computer.on(True))
        self.write(switch_settings.TEXT + "Nice=5\n")
        self.assertFalse(computer.off(True))
        self.assertTrue(switch_settings.DROP_IN.read_text(encoding="utf-8").endswith("Nice=5\n"))

    @unittest.skipIf(os.name == "nt", "links need special rights on Windows")
    def test_a_link_is_not_followed(self):
        computer = self.start()
        target = self.folder / "mine.conf"
        for name in (target, "/dev/null", self.folder / "missing"):
            target.write_text(switch_settings.TEXT, encoding="ascii")  # Even if it has our content
            switch_settings.DROP_IN.parent.mkdir(exist_ok=True)
            switch_settings.DROP_IN.symlink_to(name)
            self.assertFalse(computer.on(True))
            self.assertFalse(computer.off(True))
            self.assertTrue(switch_settings.DROP_IN.is_symlink())
            self.assertFalse((self.folder / "missing").exists())
            self.assertEqual(target.read_text(encoding="ascii"), switch_settings.TEXT)
            switch_settings.DROP_IN.unlink()

    def test_the_status_after_a_restart_that_has_to_wait(self):
        computer = self.start()
        computer.on(True)
        computer.bridges = "s1"
        computer.off(True)
        self.assertEqual((switch_settings.status()["now"], switch_settings.status()["at the next start"], switch_settings.status()["file"]), ("1", "default", "none"))
        self.assertIn("s1", computer.said[-1])
        computer.bridges = ""
        self.assertTrue(computer.off(True))  # The restart is not forgotten
        self.assertEqual((computer.pools, computer.restarts), ("", 2))
        computer.off(True)
        self.assertEqual(computer.restarts, 2)

    def test_on_again_before_the_restart_of_off(self):
        computer = self.start()
        computer.on(True)
        computer.bridges = "s1"
        computer.off(True)
        self.assertTrue(computer.on(True))
        self.assertEqual((switch_settings.status()["at the next start"], switch_settings.status()["file"], computer.restarts), ("1", "SynGuard", 1))

    def test_a_step_that_fails_can_be_repeated(self):
        for broken in ("daemon-reload", "systemctl restart", "list-br"):
            with self.subTest(broken):
                computer = self.start()
                computer.broken = {broken}
                with self.assertRaises(subprocess.CalledProcessError):
                    computer.on(True)
                computer.broken = set()
                self.assertTrue(computer.on(True))
                self.assertEqual((computer.pools, computer.restarts - ("restart" in broken)), ("1", 1))
                computer.broken = {broken}
                with self.assertRaises(subprocess.CalledProcessError):
                    computer.off(True)
                computer.broken = set()
                self.assertTrue(computer.off(True))
                self.assertEqual((computer.pools, switch_settings.DROP_IN.exists()), ("", False))

    def test_the_database_is_down(self):
        """Then the file goes away all the same, and nobody is told that everything is fine."""
        computer = self.start()
        computer.on(True)
        computer.broken = {"ovs-vsctl"}
        with self.assertRaises(subprocess.CalledProcessError):
            computer.off(True)
        self.assertFalse(switch_settings.DROP_IN.exists())
        self.assertEqual(computer.restarts, 1)  # Nobody could say whether there is a bridge

    def test_a_number_of_somebody_else_wins(self):
        file = Path(tempfile.gettempdir()) / f"synguard-test-{os.getpid()}"
        for name, state in {"a file before ours": {"others": "4"}, "a file after ours": {"others": "4", "wins": True}, "an EnvironmentFile": {"file": file}}.items():
            with self.subTest(name):
                computer = self.start(pools="4", **state)
                file.write_text("# OVS_CTL_OPTS=\nMALLOC_ARENA_MAX='4'\n", encoding="ascii")
                for _ in range(3):
                    self.assertFalse(computer.on(True))
                self.assertEqual((computer.restarts, switch_settings.DROP_IN.exists(), switch_settings.status()["at the next start"]), (0, False, "4"))
                self.assertIn("4", computer.said[0])
        file.unlink()

    def test_a_file_of_the_user_that_systemd_does_not_know_yet(self):
        for wins in (False, True):
            computer = self.start(wins=wins)
            computer.others, computer.loaded = "4", ""  # Written, but without a daemon-reload
            self.assertEqual(switch_settings.status()["at the next start"], "unknown")
            self.assertFalse(computer.on(True))
            self.assertEqual((computer.restarts, switch_settings.DROP_IN.exists()), (0, False))

    def test_a_number_that_appears_while_our_file_is_written(self):
        computer, write = self.start(wins=True), switch_settings.write_file

        def late():
            computer.others = "4"
            return write()
        with mock.patch("switch_settings.write_file", late):
            self.assertFalse(computer.on(True))
        self.assertEqual((computer.restarts, switch_settings.DROP_IN.exists(), switch_settings.status()["at the next start"]), (0, False, "4"))

    def test_rollback_preserves_an_edit_or_replacement_after_install(self):
        for change in ("edit", "replace", "removed", "same pools"):
            with self.subTest(change):
                computer = self.start()
                path = switch_settings.DROP_IN
                pools = switch_settings.next_pools
                modified = switch_settings.TEXT + "Nice=5\n"

                def change_before_check():
                    if not path.exists():
                        return pools()
                    if change == "removed":
                        path.unlink()
                    elif change == "replace":
                        other = path.with_suffix(".new")
                        other.write_bytes(switch_settings.TEXT.encode())
                        other.replace(path)  # A different file, even with identical contents
                    else:
                        self.write(modified)
                    return "1" if change == "same pools" else "4"

                with mock.patch("switch_settings.next_pools", change_before_check):
                    self.assertFalse(computer.on(True))
                self.assertEqual(computer.restarts, 0)
                if change == "removed":
                    self.assertFalse(path.exists())
                else:
                    self.assertEqual(path.read_bytes(), (switch_settings.TEXT if change == "replace" else modified).encode())

    def test_no_install_when_the_next_settings_are_unknown(self):
        computer = self.start()
        with mock.patch("switch_settings.next_pools", return_value=None):
            self.assertFalse(computer.on(True))
        self.assertFalse(switch_settings.DROP_IN.exists())
        self.assertEqual(computer.commands.count("systemctl daemon-reload"), 1)

    def test_no_restart_with_unknown_settings_on_removal(self):
        computer = self.start(pools="1")
        with mock.patch("switch_settings.next_pools", return_value=None):
            self.assertFalse(computer.off(True))
        self.assertEqual(computer.restarts, 0)

    def test_off_preserves_a_change_at_the_instant_of_removal(self):
        computer = self.start()
        self.assertTrue(computer.on(True))
        original = os.rename

        def edit_then_rename(old, new):
            self.write("other settings")
            original(old, new)

        with mock.patch("switch_settings.os.rename", edit_then_rename):
            self.assertFalse(computer.off(True))
        self.assertEqual(switch_settings.DROP_IN.read_bytes(), b"other settings")
        self.assertEqual(computer.restarts, 1)

    def test_two_simultaneous_edits_are_both_kept(self):
        computer = self.start()
        self.assertTrue(computer.on(True))
        original = os.rename

        def edits(old, new):
            self.write("first edit")
            original(old, new)
            self.write("second edit")

        with mock.patch("switch_settings.os.rename", edits):
            self.assertFalse(computer.off(True))
        self.assertEqual(switch_settings.DROP_IN.read_bytes(), b"second edit")
        backup, = switch_settings.DROP_IN.parent.glob(".synguard-*/synguard.conf")
        self.assertEqual(backup.read_bytes(), b"first edit")
        self.assertIn(str(backup), computer.said[-1])
        self.assertEqual(computer.restarts, 1)

    @unittest.skipIf(os.name == "nt", "links need special rights on Windows")
    def test_rollback_does_not_follow_a_late_link(self):
        computer = self.start()
        path, target = switch_settings.DROP_IN, self.folder / "other.conf"
        target.write_bytes(switch_settings.TEXT.encode())
        original = switch_settings.write_file

        def replace_with_link():
            created = original()
            path.unlink()
            path.symlink_to(target)
            computer.others, computer.wins = "4", True
            return created

        with mock.patch("switch_settings.write_file", replace_with_link):
            self.assertFalse(computer.on(True))
        self.assertTrue(path.is_symlink())
        self.assertEqual(target.read_bytes(), switch_settings.TEXT.encode())
        self.assertEqual(computer.restarts, 0)

    def test_a_computer_where_systemd_does_not_run(self):
        computer = self.start()
        computer.broken = {"systemctl"}
        self.assertFalse(computer.on(True))
        self.assertTrue(computer.off(True))
        self.assertEqual(switch_settings.status()["at the next start"], "unknown")
        self.assertIn("not a service", computer.said[0])

    def test_words_that_no_shell_understands(self):
        self.start()
        with mock.patch("switch_settings.run", return_value="Environment=MALLOC_ARENA_MAX=3 NOTE=$'it\\'s'\nNeedDaemonReload=no\n"):
            self.assertEqual(switch_settings.next_pools(), "3")

    def test_somebody_else_wants_the_same(self):
        computer = self.start(others="1", pools="1")
        self.assertTrue(computer.on(True))
        self.assertTrue(computer.off(True))
        self.assertEqual((computer.restarts, switch_settings.DROP_IN.exists()), (0, False))

    def test_a_file_that_cannot_be_written_leaves_nothing_behind(self):
        computer = self.start()
        with mock.patch("switch_settings.os.fsync", side_effect=OSError("disk full")), self.assertRaises(OSError):
            computer.on(True)
        self.assertEqual([path for path in self.folder.rglob("*") if path.is_file()], [])
        self.assertEqual(computer.restarts, 0)

    def test_a_file_that_appears_meanwhile_stays(self):
        computer, link = self.start(), os.link

        def late(source, target):
            Path(target).write_text("[Service]\n", encoding="ascii")
            link(source, target)
        with mock.patch("switch_settings.os.link", late):
            self.assertFalse(computer.on(True))
        self.assertEqual(switch_settings.DROP_IN.read_text(encoding="ascii"), "[Service]\n")
        self.assertEqual([path.name for path in switch_settings.DROP_IN.parent.iterdir()], ["synguard.conf"])

    @unittest.skipIf(os.name == "nt", "Windows has other permissions")
    def test_everybody_can_read_the_file(self):
        computer = self.start()
        before = os.umask(0o077)
        self.addCleanup(os.umask, before)
        computer.on()
        self.assertEqual((switch_settings.DROP_IN.stat().st_mode & 0o777, switch_settings.DROP_IN.parent.stat().st_mode & 0o777), (0o644, 0o755))

    def test_off_without_on(self):
        computer = self.start()
        self.assertTrue(computer.off(True))
        self.assertEqual([command for command in computer.commands if any(word in command for word in (" set ", " remove ", "restart"))], [])

    def test_both_notes_of_the_limit_go_together(self):
        computer = self.start()
        computer.on(wanted=50000)
        computer.off()
        self.assertEqual(sum(" remove " in command for command in computer.commands), 1)

    def test_a_program_that_does_not_answer(self):
        self.start()
        with mock.patch("switch_settings.subprocess.run", side_effect=subprocess.TimeoutExpired("systemctl", 60)), mock.patch("sys.stderr"):
            for what in ("on", "off", "status"):
                self.assertEqual(switch_settings.main([what]), 1)

    def test_the_result_of_the_program(self):
        self.start()
        self.write("[Service]\n")
        with mock.patch("sys.stdout"):
            self.assertEqual([switch_settings.main([what]) for what in ("on", "off", "status")], [1, 1, 0])


@unittest.skipUnless(os.name == "posix", "needs a shell")
class Start(unittest.TestCase):
    """start.sh with programs that only write down how they were called."""
    def run_it(self, bridges="", **environment):
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / "log"
            for name in ("sudo", "mn", "gnome-terminal", "sleep", "ovs-vsctl", "python3"):
                text = {"sudo": 'exec "$@"', "ovs-vsctl": f"printf '{bridges}'"}.get(name, "")
                (Path(folder) / name).write_text(f'#!/bin/sh\necho "{name} $*" >> "{log}"\n{text}\n', encoding="ascii")
                (Path(folder) / name).chmod(0o755)
            script = Path(folder) / "start.sh"
            script.write_bytes((Path(__file__).parent.parent / "start.sh").read_bytes().replace(b"\r\n", b"\n"))
            result = subprocess.run(["bash", str(script)], env={**os.environ, "PATH": f"{folder}:{os.environ['PATH']}", **environment}, capture_output=True, text=True, timeout=30)
            return log.read_text(encoding="ascii").splitlines(), result.stdout

    def test_the_usual_start(self):
        for bridges in ("", "s1\\ns2\\n"):  # Also after a Mininet that was not closed
            log, _ = self.run_it(bridges)
            self.assertIn("mn -c", log)
            self.assertIn("python3 switch_settings.py on --restart", log)
            self.assertEqual(sum(line.startswith("gnome-terminal") for line in log), 2)

    def test_bridges_that_are_not_from_mininet(self):
        """"mn -c" would delete them, and a restart would interrupt them."""
        log, output = self.run_it("s1\\nbr-int\\n")
        self.assertNotIn("mn -c", log)
        self.assertIn("python3 switch_settings.py on", log)
        self.assertNotIn("python3 switch_settings.py on --restart", log)
        self.assertIn("br-int", output)

    def test_the_database_does_not_answer(self):
        """Then nobody knows whether there are other bridges."""
        log, _ = self.run_it("' ; exit 1 #")
        self.assertNotIn("mn -c", log)
        self.assertNotIn("python3 switch_settings.py on --restart", log)

    def test_without_the_settings(self):
        log, _ = self.run_it(SWITCH_SETTINGS="off")
        self.assertFalse([line for line in log if "switch_settings.py on" in line or "switch_settings.py off" in line])


if __name__ == "__main__":
    unittest.main()
