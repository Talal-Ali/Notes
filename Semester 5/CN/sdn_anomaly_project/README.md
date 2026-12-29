# Project 27 — SDN Network Telemetry and Traffic Anomaly Detection

Mininet + Open vSwitch (OpenFlow 1.3) + os-ken controller (maintained Ryu fork, same API) + Prometheus/Grafana.

## Layout

| Path | Owner | Content |
|---|---|---|
| `talal_network/topology.py` | Talal (24k0863) | 2 routers, 3 subnets, transit /30, static routes, link loss |
| `talal_network/forwarding.py` | Talal | Controller L2 forwarding, per-flow (src, dst, proto, dst-port) rules |
| `talal_network/scenarios.py`, `probe.py` | Talal | Services, benign traffic, SYN/UDP flood + port scan at low/medium/high, pcaps, scenario log |
| `talal_network/validation.py` | Talal | Interfaces, routing tables, traceroute path check, connectivity matrix |
| `sarim_telemetry/collector.py`, `events.py` | Sarim (24k0718) | Flow/port stats polling (1/2/5 s), Prometheus exporter, stats msgs/s, CPU, RTT |
| `sarim_telemetry/monitoring/` | Sarim | Prometheus config, Grafana datasource + dashboard |
| `sarim_telemetry/overhead.py` | Sarim | Overhead/CPU tables and plots |
| `mawavia_detection/detector.py` | Mawavia (24k0507) | EWMA z-score on packet rate and new-flow rate, dst-port entropy, per-source attribution |
| `mawavia_detection/response.py` | Mawavia | Alerts, ingress drop or meter rule, install/effect timing, flow-removed handling |
| `mawavia_detection/evaluation.py` | Mawavia | Detection delay, false positives, mitigation time tables and plots |
| `config.py` | shared | Addressing plan, rates, thresholds, timings |
| `main.py` | shared | Ties everything together |

Addressing: Subnet A 10.27.10.0/24 (h1, h2, att) — R1 — 10.27.254.0/30 — R2 — Subnet B 10.27.20.0/24 (srv1, srv2) and Subnet C 10.27.30.0/24 (mon).

## Setup (Ubuntu 22.04/24.04)

```bash
sudo apt install mininet openvswitch-switch hping3 iperf3 tshark traceroute ethtool curl python3-matplotlib
sudo pip3 install -r requirements.txt        # add --break-system-packages on 24.04
```

Optional dashboard: `docker compose -f sarim_telemetry/monitoring/docker-compose.yml up -d` (or pass `--grafana`), then open http://localhost:3000 → SDN folder.

## Run

```bash
sudo python3 main.py validate                       # D1: validation.txt with routes, traceroute, connectivity
sudo python3 main.py demo                           # D2: live network + Mininet CLI
sudo python3 main.py experiment                     # D4/D5: full plan (3 intervals x 3 loss levels)
sudo python3 main.py experiment --intervals 1 --losses 0 --reps 1 --normal-runs 2   # quick run
python3 main.py report results/<timestamp>          # rebuild tables and charts
```

Global options: `--mode drop|meter`, `--datapath kernel|user` (use `user` where the OVS kernel module is unavailable), `--controller <path to osken-manager>`, `--grafana`.

If a run is interrupted: `sudo mn -c`.

## Outputs (`results/<timestamp>/`)

- `poll_<i>s/polling.jsonl` stats msgs/s, CPU, RTT per poll · `observations.jsonl` detector features per poll · `alerts.jsonl` alert / installed / effective / removed events · `controller.log`
- `poll_<i>s/loss_<l>/validation.txt`, `scenarios.jsonl`, `probe_h*.log`, `pcaps/*.pcapng` (attacker, server, OpenFlow channel; first repetition)
- `overhead_summary.csv`, `detection_runs.csv`, `detection_summary.csv`, `false_positive_runs.csv`, `false_positive_summary.csv`
- `overhead.png`, `detection_delay.png`, `mitigation_time.png`, `false_positive_rate.png`

Detection delay = first alert for the attacker − attack start. Mitigation time = alert → first poll that fully starts after the rule is confirmed (barrier reply) and shows the attacker's forwarded rate at or below the limit. Install latency = alert → barrier reply.
