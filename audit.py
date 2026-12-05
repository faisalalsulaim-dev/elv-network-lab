import re
from dataclasses import dataclass, field


@dataclass
class Config:
    globals: list[str] = field(default_factory=list)
    blocks: dict[str, list[str]] = field(default_factory=dict)


def parse(text: str) -> Config:
    result = Config()
    current = None
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("!"):
            current = None
            continue
        line = " ".join(raw.split()).lower()
        if raw[0].isspace():
            if current is not None:
                current.append(line)
        elif line.startswith(("interface ", "vlan ", "ip access-list ", "line vty ")):
            current = result.blocks.setdefault(line, [])
        else:
            result.globals.append(line)
            current = None
    return result


def acl_rules(lines: list[str]) -> list[str]:
    rules = []
    for line in lines:
        rule = re.sub(r"^\d+ ", "", line)
        if rule.startswith("remark "):
            continue
        rule = re.sub(r"(?<!\S)(\d+\.\d+\.\d+\.\d+) 0\.0\.0\.0(?!\S)", r"host \1", rule)
        rules.append(rule)
    return rules


def canonical_interface(lines: list[str]) -> list[str]:
    checked = []
    for line in lines:
        if line == "no shutdown" or line == "no ip address":
            continue
        if line.startswith(("ip address ", "ipv6 ", "encapsulation ", "ip access-group ",
                            "switchport ", "shutdown")):
            if line.startswith("switchport trunk allowed vlan "):
                vlans = set()
                for interval in line.split()[-1].split(","):
                    start, _, end = interval.partition("-")
                    if not start.isdecimal() or (end and not end.isdecimal()):
                        break
                    low, high = int(start), int(end or start)
                    if not 1 <= low <= high <= 4094:
                        break
                    vlans.update(range(low, high + 1))
                else:
                    line = "switchport trunk allowed vlan " + ",".join(map(str, sorted(vlans)))
            checked.append(line)
    return sorted(checked)


def vty_lines(config: Config) -> dict[int, list[str]]:
    settings = {}
    for header, commands in config.blocks.items():
        match = re.fullmatch(r"line vty (\d+)(?: (\d+))?", header)
        if match:
            start, end = match.groups()
            relevant = sorted(line for line in commands if line.startswith(
                ("access-class ", "login", "transport input ")
            ))
            for number in range(int(start), min(99, int(end or start)) + 1):
                settings[number] = relevant
    return settings


def management_acl(config: Config) -> list[str]:
    rules = [line.removeprefix("access-list 19 ") for line in config.globals
             if line.startswith("access-list 19 ")]
    rules.extend(config.blocks.get("ip access-list standard 19", []))
    return [rule.replace("permit host ", "permit ", 1) for rule in acl_rules(rules)]


def audit_config(expected_text: str, actual_text: str) -> list[str]:
    expected, actual = parse(expected_text), parse(actual_text)
    issues = []
    for prefix in ("hostname ", "vtp mode ", "ip default-gateway "):
        wanted = [line for line in expected.globals if line.startswith(prefix)]
        observed = [line for line in actual.globals if line.startswith(prefix)]
        if wanted and wanted != observed:
            issues.append(f"{prefix.strip()}: expected {wanted}, found {observed}")
    if management_acl(expected) != management_acl(actual):
        issues.append("IPv4 management ACL 19 differs")

    for header, wanted in expected.blocks.items():
        if header.startswith("line vty "):
            continue
        if header not in actual.blocks:
            issues.append(f"Missing {header}")
            continue
        observed = actual.blocks[header]
        if header.startswith("interface "):
            matches = canonical_interface(wanted) == canonical_interface(observed)
        elif header.startswith("ip access-list "):
            matches = acl_rules(wanted) == acl_rules(observed)
        else:
            matches = wanted == observed
        if not matches:
            issues.append(f"{header}: settings differ")

    expected_vty, actual_vty = vty_lines(expected), vty_lines(actual)
    for line in sorted(expected_vty.keys() | actual_vty.keys()):
        wanted = expected_vty.get(line, expected_vty.get(0))
        if wanted != actual_vty.get(line):
            issues.append(f"VTY {line}: access settings differ")
    return issues
