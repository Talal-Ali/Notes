import json
import os
import signal
import subprocess
import time
from pathlib import Path

import config

PROBE = Path(__file__).resolve().with_name("probe.py")


def host_ip(name):
    return config.HOSTS[name][0].split("/")[0]


class TrafficRunner:
    def __init__(self, net, out_dir, labels=None):
        self.net = net
        self.out = Path(out_dir)
        self.out.mkdir(parents=True, exist_ok=True)
        self.labels = labels or {}
        self.pids = []

    def spawn(self, host, command, log="/dev/null"):
        self.net[host].cmd(f"{command} > {log} 2>&1 &")
        pid = self.net[host].lastPid
        self.pids.append(pid)
        return pid

    def kill(self, pid):
        for target in (lambda: os.killpg(pid, signal.SIGTERM), lambda: os.kill(pid, signal.SIGTERM)):
            try:
                target()
                return
            except (ProcessLookupError, PermissionError):
                continue

    def start_services(self):
        self.spawn("srv1", f"python3 -m http.server 80 --bind {host_ip('srv1')}")
        self.spawn("srv2", "iperf3 -s -p 5201")
        self.spawn("srv2", "iperf3 -s -p 5202")
        for host, port in (("srv1", 80), ("srv2", 5201), ("srv2", 5202)):
            deadline = time.time() + 20
            while f":{port} " not in self.net[host].cmd("ss -tln") and time.time() < deadline:
                time.sleep(0.5)

    def start_background(self):
        url = f"http://{host_ip('srv1')}/"
        for name, port in (("h1", 5201), ("h2", 5202)):
            self.spawn(name, f"python3 {PROBE} {url} {self.out / f'probe_{name}.log'} 0.5")
            self.spawn(name, f"iperf3 -c {host_ip('srv2')} -p {port} -b 2M -t 86400")
        self.spawn("h1", f"ping -i 1 {host_ip('srv1')}")
        self.spawn("h2", f"ping -i 1 {host_ip('mon')}")

    def attack_command(self, kind, rate):
        gap = max(1, int(1_000_000 / rate))
        base = f"hping3 -q -s 40000 -k -i u{gap}"
        commands = {
            "syn_flood": f"{base} -S -p 80 {config.ATTACK_TARGET}",
            "udp_flood": f"{base} --udp -d 64 -p 9999 {config.ATTACK_TARGET}",
            "port_scan": f"{base} -S -p ++1 {config.ATTACK_TARGET}",
        }
        return commands[kind]

    def start_captures(self, tag, seconds):
        cap_dir = self.out / "pcaps"
        cap_dir.mkdir(exist_ok=True)
        procs = []
        for host, intf in (("att", "att-eth0"), ("srv1", "srv1-eth0")):
            path = cap_dir / f"{tag}_{intf}.pcapng"
            procs.append(self.net[host].popen(["tshark", "-q", "-i", intf, "-s", "128", "-a", f"duration:{seconds}",
                                               "-w", str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        path = cap_dir / f"{tag}_openflow.pcapng"
        procs.append(subprocess.Popen(["tshark", "-q", "-i", "lo", "-f", f"tcp port {config.CONTROLLER_PORT}",
                                       "-s", "512", "-a", f"duration:{seconds}", "-w", str(path)],
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        time.sleep(2)
        return procs

    def benign_ratio(self, start, end):
        ok = total = 0
        for name in ("h1", "h2"):
            path = self.out / f"probe_{name}.log"
            if not path.exists():
                continue
            for line in path.read_text().splitlines():
                parts = line.split()
                if len(parts) == 2 and start <= float(parts[0]) <= end:
                    total += 1
                    ok += int(parts[1])
        return ok / total if total else None

    def reset_mitigations(self):
        for name in config.SWITCHES:
            subprocess.run(["ovs-ofctl", "-O", "OpenFlow13", "del-flows", name,
                            f"table={config.MITIGATION_TABLE},cookie={config.MITIGATION_COOKIE}/-1"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def run(self, kind, level, rep, pre, attack, post, capture=False):
        rate = config.ATTACK_RATES.get(kind, {}).get(level)
        tag = f"{kind}_{level}_rep{rep}" if rate else f"{kind}_rep{rep}"
        captures = self.start_captures(tag, pre + attack + post) if capture else []
        record = {**self.labels, "tag": tag, "kind": kind, "level": level if rate else None, "rep": rep, "rate_pps": rate,
                  "attacker_ip": host_ip("att") if rate else None, "target_ip": config.ATTACK_TARGET if rate else None,
                  "t_start": time.time()}
        time.sleep(pre)
        record["window_start"] = time.time()
        pid = self.spawn("att", self.attack_command(kind, rate)) if rate else None
        time.sleep(attack)
        if pid:
            self.kill(pid)
        record["window_end"] = time.time()
        time.sleep(post)
        record["t_end"] = time.time()
        for proc in captures:
            proc.wait()
        record["benign_http_success"] = self.benign_ratio(record["window_start"], record["window_end"])
        self.reset_mitigations()
        with open(self.out / "scenarios.jsonl", "a") as log:
            log.write(json.dumps(record) + "\n")
        return record

    def stop(self):
        for pid in reversed(self.pids):
            self.kill(pid)
        self.pids.clear()
