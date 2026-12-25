# ELV Network Lab

[![Tests](https://github.com/faisalalsulaim-dev/elv-network-lab/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/faisalalsulaim-dev/elv-network-lab/actions/workflows/tests.yml)

A Cisco Packet Tracer lab for a fictional building. It separates CCTV, access control, voice and building management on an 802.1Q trunk. Router ACLs allow each camera to exchange IPv4 traffic with the recorder at `10.44.150.10`. A Python utility audits IOS configurations and can collect backups over SSH with Netmiko.

## Topology

![Logical workspace in Cisco Packet Tracer showing the router, switch, and seven ELV endpoints](docs/images/packet-tracer-topology.png)

```mermaid
flowchart TD
    R["R1 · Cisco 1941"] ---|"Gi0/0 ↔ Gi0/1 · 802.1Q"| S["SW1 · Catalyst 2960"]
    S --- C["CAM01 and CAM02 · VLANs 110 and 111"]
    S --- E["Access control, voice and BMS · VLANs 120, 130, 140"]
    S --- N["NVR01 · VLAN 150"]
    S --- A["ADMIN01 · VLAN 199"]
```

| VLAN | Endpoint | Subnet | Endpoint IP | SW1 port |
| ---: | --- | --- | --- | --- |
| 110 | CAM01 | 10.44.110.0/29 | 10.44.110.2 | Fa0/1 |
| 111 | CAM02 | 10.44.111.0/29 | 10.44.111.2 | Fa0/2 |
| 120 | ACS01 | 10.44.120.0/24 | 10.44.120.10 | Fa0/3 |
| 130 | VOICE01 | 10.44.130.0/24 | 10.44.130.10 | Fa0/4 |
| 140 | BMS01 | 10.44.140.0/24 | 10.44.140.10 | Fa0/5 |
| 150 | NVR01 | 10.44.150.0/24 | 10.44.150.10 | Fa0/6 |
| 199 | ADMIN01 | 10.44.199.0/24 | 10.44.199.10 | Fa0/7 |
| 999 | Parking and native VLAN | — | — | Unused ports are shut down |

R1 provides the `.1` gateway for each routed VLAN. SW1 uses `10.44.199.2` for management. The [IP plan CSV](docs/ip-plan.csv) lists masks, gateways and assignment details. The lab uses static addressing, with PCs and a server representing ELV endpoints for reachability checks.

## Open and verify

1. Open [elv-network-lab.pkt](elv-network-lab.pkt) in Cisco Packet Tracer and select **Realtime**.
2. Use **Scenario 2** in the User Created PDU list to review the verification probes. Click **Fire** to repeat a probe. If an allowed first probe times out during ARP resolution, fire it again.
3. For packet-level inspection, use **Simulation**, the **Add Simple PDU** tool and **Capture/Forward**. On R1, `show ip interface brief` and `show access-lists` show the routed interfaces and ACLs. On SW1, use `show vlan brief` and `show interfaces trunk`.

| ICMP probe | Expected | Observed in Scenario 2 |
| --- | --- | --- |
| CAM01 → NVR01 | Allow | Successful |
| CAM02 → NVR01 | Allow | Successful |
| NVR01 → CAM01 | Allow | Successful |
| CAM01 → CAM02 | Deny | Failed as expected |
| CAM01 → ACS01 | Deny | Failed as expected |
| BMS01 → CAM01 | Deny | Failed as expected |

Scenario 0 and Scenario 1 retain setup probes from before NVR01's gateway was finalized. Scenario 2 contains the acceptance checks.

## How camera isolation works

Each camera has its own access VLAN, so traffic between cameras must traverse the router. On each camera subinterface, the inbound ACL checks the camera's source IP and permits only the recorder IP as the destination. The outbound ACL permits traffic from the recorder to that camera IP. Each ACL ends with an explicit deny. ARP to the local gateway remains available for IPv4 forwarding. The recorder's address is a single host match, so another address in VLAN 150 does not receive the same permission.

The camera ACLs are stateless IPv4 policy. They allow all IPv4 protocols between the designated addresses. The lab uses ICMP to demonstrate reachability and does not implement streaming, voice call setup or BACnet services. The non-camera VLANs are routed by default. On a deployed system the application protocols, trusted source addresses and inter-service policy depend on the actual equipment.

## Audit Packet Tracer exports

Requires Python 3.10 or later. From the project directory:

```text
python manage_lab.py audit evidence/packet-tracer
python -m unittest discover -s tests -v
```

The supplied [Packet Tracer exports](evidence/packet-tracer) are the running configurations captured after applying the [baseline](ios). To audit a changed simulation, open each IOS device and export from **Config → Settings → Running Config → Export**. Save the files as `R1.txt` and `SW1.txt` in a single directory and pass that directory to `audit`. The comparison checks ordered ACL rules, interface assignments, trunk VLANs, management and unused port settings. It ignores platform defaults outside those controls. Exit statuses are `0` for pass, `1` for drift and `2` for missing inputs or collection errors.

GitHub Actions runs the Python suite and audits the included configuration exports on pushes and pull requests targeting `main`. Use Packet Tracer to rerun the ICMP probes.

## Collect and audit over SSH

```text
python -m pip install -r requirements.txt
python manage_lab.py backup
```

Use this path on real IOS equipment or a lab emulator with an SSH endpoint reachable from the machine running Python. Packet Tracer uses the export-and-audit workflow above. On the IOS targets, provision SSHv2 with an appropriate local account and keys, and give the account permission to run `show running-config`. Use ADMIN01's address or adjust the management ACL and baseline for the real management station. Edit [inventory.json](inventory.json) with the reachable management IPs and ports. Add the devices' independently verified host keys to `~/.ssh/known_hosts` or pass a verified file with `--known-hosts`.

The script prompts for credentials or reads `ELV_SSH_USERNAME` and `ELV_SSH_PASSWORD` from the environment. Set `ELV_ENABLE_SECRET` when the account must enter privileged EXEC. The collector issues `show running-config`, saves raw output under `backups/` in a new UTC-timestamped directory, and audits it locally. Keep the backup folder private because live configurations may contain credentials or network details. The automated SSH collection test uses a mocked Netmiko connection.

## References

- [Cisco IOS 802.1Q inter-VLAN routing](https://www.cisco.com/c/en/us/support/docs/lan-switching/inter-vlan-routing/14976-50.html)
- [Cisco IOS access control lists](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/sec_data_acl/configuration/xe-16-6/sec-data-acl-xe-16-6-book.pdf)
- [Netmiko Cisco IOS connection options](https://ktbyers.github.io/netmiko/docs/netmiko/cisco/cisco_ios.html)

## License

[MIT](LICENSE)
