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
    """Open vSwitch and systemd, as far as the program uses them."""
    def __init__(self, limit="", bridges="", has_service=True, pools=""):
        self.values = {"other_config:flow-limit": limit, switch_settings.OURS: ""}
        self.bridges, self.has_service, self.pools, self.commands, self.said = bridges, has_service, pools, [], []

    def run(self, command, **_):
        self.commands.append(" ".join(command))
        output, code = "", 0
        if command[0] == "ovs-vsctl":
            what, *rest = [word for word in command[1:] if not word.startswith("--")]
            if what == "get":
                output = self.values[rest[-1]] and f'"{self.values[rest[-1]]}"\n'
            elif what == "set":
                self.values |= dict(word.split("=") for word in rest[2:])
            elif what == "remove":
                self.values[":".join(rest[2:])] = ""
            elif what == "list-br":
                output = self.bridges
        elif command[1] == "cat":
            code = 0 if self.has_service else 1
        elif command[1] == "restart":
            self.pools = "1" if switch_settings.DROP_IN.exists() else ""
        return subprocess.CompletedProcess(command, code, output, "")

    @property
    def restarts(self):
        return sum(command.startswith("systemctl restart") for command in self.commands)


class Settings(unittest.TestCase):
    def start(self, **state):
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
        self.assertEqual((computer.restarts, len(computer.said)), (0, 2))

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


if __name__ == "__main__":
    unittest.main()
