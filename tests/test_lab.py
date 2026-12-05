import csv
from ipaddress import IPv4Interface
from pathlib import Path
import unittest
from unittest.mock import MagicMock

from audit import audit_config
from manage_lab import collect_running_config, read_inventory


ROOT = Path(__file__).resolve().parents[1]
R1 = (ROOT / "ios" / "R1.txt").read_text()
SW1 = (ROOT / "ios" / "SW1.txt").read_text()


class AuditTests(unittest.TestCase):
    def test_packet_tracer_exports_match(self):
        for name, baseline in (("R1", R1), ("SW1", SW1)):
            with self.subTest(name=name):
                actual = (ROOT / "evidence" / "packet-tracer" / f"{name}.txt").read_text()
                self.assertEqual(audit_config(baseline, actual), [])

    def test_rejects_added_permit_and_changed_acl_order(self):
        broad = R1.replace(" deny ip any any", " permit ip any any\n deny ip any any", 1)
        reverse = R1.replace(
            " permit ip host 10.44.110.2 host 10.44.150.10\n deny ip any any",
            " deny ip any any\n permit ip host 10.44.110.2 host 10.44.150.10", 1,
        )
        for actual in (broad, reverse):
            self.assertIn("ip access-list extended cam01-in: settings differ", audit_config(R1, actual))

    def test_detects_removed_outbound_acl(self):
        changed = R1.replace(" ip access-group CAM02-OUT out\n", "")
        self.assertIn("interface gigabitethernet0/0.111: settings differ", audit_config(R1, changed))

    def test_detects_unrestricted_trunk(self):
        changed = SW1.replace(" switchport trunk allowed vlan 110-111,120,130,140,150,199,999\n", "")
        self.assertIn("interface gigabitethernet0/1: settings differ", audit_config(SW1, changed))

    def test_accepts_equivalent_ios_syntax(self):
        expanded = SW1.replace("110-111,120", "110,111,120")
        wildcard = R1.replace(
            " permit ip host 10.44.110.2 host 10.44.150.10",
            " 10 permit ip 10.44.110.2 0.0.0.0 10.44.150.10 0.0.0.0",
        )
        self.assertEqual(audit_config(R1, wildcard), [])
        self.assertEqual(audit_config(SW1, expanded), [])

    def test_detects_telnet_enabled_on_additional_vty_lines(self):
        changed = R1 + "line vty 5 15\n login local\n transport input telnet\n"
        self.assertIn("VTY 5: access settings differ", audit_config(R1, changed))

    def test_ip_plan_has_unique_addresses_and_routed_gateways(self):
        with (ROOT / "docs" / "ip-plan.csv").open(newline="") as source:
            plan = list(csv.DictReader(source))
        self.assertEqual(len({row["ip"] for row in plan}), len(plan))
        for row in plan:
            interface = IPv4Interface(f'{row["ip"]}/{row["subnet_mask"]}')
            self.assertIn(IPv4Interface(row["gateway"]).ip, interface.network)
            self.assertIn(f' ip address {row["gateway"]} {row["subnet_mask"]}', R1)


class BackupTests(unittest.TestCase):
    def test_collects_config_over_verified_ssh(self):
        connect = MagicMock()
        session = connect.return_value.__enter__.return_value
        session.check_enable_mode.return_value = False
        session.send_command.return_value = "hostname R1\n!\n"
        device = read_inventory(ROOT / "inventory.json")["R1"]
        output = collect_running_config(connect, device, "lab", "fake", "fake-enable", Path("known_hosts"))
        self.assertEqual(output, "hostname R1\n!\n")
        self.assertTrue(connect.call_args.kwargs["ssh_strict"])
        self.assertTrue(connect.call_args.kwargs["system_host_keys"])
        self.assertEqual(connect.call_args.kwargs["alt_key_file"], "known_hosts")
        session.enable.assert_called_once()
        session.send_command.assert_called_once_with("show running-config", read_timeout=30)

    def test_rejects_non_configuration_output(self):
        connect = MagicMock()
        connect.return_value.__enter__.return_value.send_command.return_value = "% Invalid input"
        with self.assertRaisesRegex(ValueError, "running configuration"):
            collect_running_config(connect, {"host": "10.44.199.1", "port": 22}, "lab", "fake", "", None)
