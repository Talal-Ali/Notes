import re
import subprocess
from pathlib import Path

import config

EXPECTED_PATH = ["10.27.10.1", "10.27.254.2", "10.27.20.10"]


def ip_of(name):
    return config.HOSTS[name][0].split("/")[0]


def connectivity(net):
    names = list(config.HOSTS)
    for src in names:
        net[src].cmd(f"ping -c 1 -W 1 {config.HOSTS[src][1]}")
    matrix, ok = {}, 0
    for src in names:
        for dst in names:
            if src == dst:
                continue
            reply = net[src].cmd(f"ping -c 3 -i 0.2 -W 1 {ip_of(dst)}")
            received = re.search(r"(\d+) received", reply)
            success = bool(received and int(received.group(1)) > 0)
            matrix[(src, dst)] = success
            ok += success
    return matrix, ok, len(matrix)


def trace(net, src, dst_ip):
    output = net[src].cmd(f"traceroute -n -w 1 -q 1 {dst_ip}")
    hops = [line.split()[1] for line in output.splitlines()[1:] if len(line.split()) > 1]
    return output, hops


def validate(net, out_file):
    matrix, ok, total = connectivity(net)
    sections = []
    for name in list(config.ROUTERS) + list(config.HOSTS):
        sections.append(f"## {name} interfaces\n{net[name].cmd('ip -br addr')}")
        sections.append(f"## {name} routing table\n{net[name].cmd('ip route')}")
    trace_out, hops = trace(net, "h1", ip_of("srv1"))
    path_ok = hops == EXPECTED_PATH
    sections.append(f"## traceroute h1 -> srv1\n{trace_out}\nexpected {EXPECTED_PATH}\nobserved {hops}\n"
                    f"path {'PASS' if path_ok else 'FAIL'}")
    sections.append(f"## traceroute h1 -> mon\n{trace(net, 'h1', ip_of('mon'))[0]}")
    rows = "\n".join(f"{s:>5} -> {d:<5} {'OK' if v else 'FAIL'}" for (s, d), v in matrix.items())
    sections.append(f"## connectivity {ok}/{total}\n{rows}")
    for switch in config.SWITCHES:
        flows = subprocess.run(["ovs-ofctl", "-O", "OpenFlow13", "dump-flows", switch],
                               capture_output=True, text=True).stdout
        sections.append(f"## {switch} flow table\n{flows}")
    Path(out_file).parent.mkdir(parents=True, exist_ok=True)
    Path(out_file).write_text("\n\n".join(sections) + "\n")
    return path_ok and ok == total, ok, total, path_ok
