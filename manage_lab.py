import argparse
from datetime import datetime, timezone
from getpass import getpass
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import sys

from audit import audit_config, parse


ROOT = Path(__file__).resolve().parent
DEVICES = ("R1", "SW1")


def read_inventory(path: Path) -> dict:
    inventory = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(inventory, dict) or set(inventory) != set(DEVICES):
        raise ValueError("Inventory must contain the R1 and SW1 entries.")
    for name, device in inventory.items():
        if not isinstance(device, dict) or set(device) != {"host", "port"}:
            raise ValueError(f"{name}: expected only host and port.")
        if not isinstance(device["host"], str):
            raise ValueError(f"{name}: expected an IPv4 address string.")
        IPv4Address(device["host"])
        port = device["port"]
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError(f"{name}: invalid SSH port.")
    return inventory


def check_folder(source: Path, baseline: Path) -> int:
    drift = False
    missing = False
    for name in DEVICES:
        try:
            expected = (baseline / f"{name}.txt").read_text(encoding="utf-8-sig")
            actual = (source / f"{name}.txt").read_text(encoding="utf-8-sig")
        except (OSError, UnicodeError) as exc:
            print(f"{name}: cannot read the configuration ({exc})", file=sys.stderr)
            missing = True
            continue
        if f"hostname {name.lower()}" not in parse(expected).globals:
            print(f"{name}: the baseline hostname is missing or invalid", file=sys.stderr)
            missing = True
            continue
        differences = audit_config(expected, actual)
        if differences:
            drift = True
            print(f"{name}: DRIFT")
            for difference in differences:
                print(f"  - {difference}")
        else:
            print(f"{name}: PASS")
    return 2 if missing else int(drift)


def collect_running_config(connect, device: dict, username: str, password: str,
                           enable_secret: str, known_hosts: Path | None) -> str:
    options = dict(
        device_type="cisco_ios", host=device["host"], port=device["port"],
        username=username, password=password, secret=enable_secret, conn_timeout=10,
        auth_timeout=10, banner_timeout=10, ssh_strict=True, system_host_keys=True,
    )
    if known_hosts is not None:
        options.update(alt_host_keys=True, alt_key_file=str(known_hosts))
    with connect(**options) as session:
        if enable_secret and not session.check_enable_mode():
            session.enable()
        running = session.send_command("show running-config", read_timeout=30)
    if not any(line.startswith("hostname ") for line in running.splitlines()):
        raise ValueError("Device did not return a running configuration.")
    return running.rstrip() + "\n"


def backup(args) -> int:
    try:
        from netmiko import ConnectHandler
        from netmiko.exceptions import NetmikoBaseException
        from paramiko.ssh_exception import SSHException
    except ImportError:
        print("Install the live backup dependency with pip install -r requirements.txt.", file=sys.stderr)
        return 2

    try:
        inventory = read_inventory(args.inventory)
        if args.known_hosts and not args.known_hosts.is_file():
            raise ValueError("The supplied known_hosts file does not exist.")
        username = os.getenv("ELV_SSH_USERNAME") or input("SSH username: ").strip()
        password = os.getenv("ELV_SSH_PASSWORD") or getpass("SSH password: ")
        if not username or not password:
            raise ValueError("SSH username and password are required.")
        output = args.output / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
        output.mkdir(parents=True, mode=0o700)
    except (OSError, ValueError, EOFError) as exc:
        print(exc, file=sys.stderr)
        return 2

    failed = False
    for name in DEVICES:
        try:
            running = collect_running_config(
                ConnectHandler, inventory[name], username, password,
                os.getenv("ELV_ENABLE_SECRET", ""), args.known_hosts,
            )
            with (output / f"{name}.txt").open("x", encoding="utf-8") as destination:
                destination.write(running)
            print(f"{name}: saved running configuration")
        except (NetmikoBaseException, SSHException, OSError, ValueError) as exc:
            print(f"{name}: backup failed ({exc.__class__.__name__})", file=sys.stderr)
            failed = True
    print(f"Backup directory: {output}")
    status = check_folder(output, args.baseline)
    return 2 if failed else status


def main() -> int:
    cli = argparse.ArgumentParser(description="Back up and audit the ELV lab IOS configurations.")
    cli.add_argument("--baseline", type=Path, default=ROOT / "ios")
    commands = cli.add_subparsers(dest="command", required=True)
    audit = commands.add_parser("audit", help="Compare saved R1.txt and SW1.txt files offline")
    audit.add_argument("source", type=Path)
    live = commands.add_parser("backup", help="Collect running configurations by SSH and audit them")
    live.add_argument("--inventory", type=Path, default=ROOT / "inventory.json")
    live.add_argument("--output", type=Path, default=ROOT / "backups")
    live.add_argument("--known-hosts", type=Path)
    args = cli.parse_args()
    return check_folder(args.source, args.baseline) if args.command == "audit" else backup(args)


if __name__ == "__main__":
    raise SystemExit(main())
