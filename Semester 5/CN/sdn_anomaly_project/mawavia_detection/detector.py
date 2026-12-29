import ipaddress
import math
from collections import Counter

import config

METRICS = ("pps", "new_flows", "entropy")
PROTECTED = ipaddress.ip_network(config.PROTECTED_SUBNET)
FLOOD_KIND = {6: "syn_flood", 17: "udp_flood", 1: "icmp_flood"}


class Ewma:
    def __init__(self, std_floor):
        self.std_floor = std_floor
        self.mean = None
        self.var = 0.0

    @property
    def std(self):
        return max(math.sqrt(self.var), self.std_floor)

    def score(self, value):
        if self.mean is None:
            return 0.0
        return (value - self.mean) / self.std

    def update(self, value, alpha, clip=None):
        if self.mean is None:
            self.mean = value
            return
        diff = value - self.mean
        if clip:
            diff = max(-clip * self.std, min(clip * self.std, diff))
        self.mean += alpha * diff
        self.var = (1 - alpha) * (self.var + alpha * diff * diff)


class Detector:
    def __init__(self, warmup_samples):
        self.baselines = {m: Ewma(config.STD_FLOOR[m]) for m in METRICS}
        self.source_baselines = {"packets": {}, "new_flows": {}}
        self.warmup = warmup_samples
        self.samples = 0
        self.previous = None

    @property
    def ready(self):
        return self.samples >= self.warmup

    def observe(self, values, sources, dt):
        scores = {m: self.baselines[m].score(values[m]) for m in METRICS}
        flagged = set()
        if self.ready:
            flagged = {m for m in METRICS
                       if scores[m] > config.Z_THRESHOLD
                       and values[m] - self.baselines[m].mean >= config.MIN_DELTA[m]}
            if "pps" in flagged and self.previous is not None:
                baseline = self.baselines["pps"]
                pair = (values["pps"] + self.previous["pps"]) / 2 - baseline.mean
                if pair * math.sqrt(2) / baseline.std <= config.Z_THRESHOLD or pair < config.MIN_DELTA["pps"] / 2:
                    flagged.discard("pps")
        self.previous = values
        clip = config.EWMA_CLIP if self.ready else None
        alpha = config.EWMA_FLAGGED_ALPHA if flagged else config.EWMA_ALPHA
        for m in METRICS:
            self.baselines[m].update(values[m], alpha, clip)
        if not flagged:
            for key, store in self.source_baselines.items():
                for src in set(store) | set(sources):
                    rate = sources[src][key] / dt if src in sources else 0.0
                    store.setdefault(src, Ewma(0.0)).update(rate, config.EWMA_ALPHA)
            self.samples += 1
        return flagged, scores

    def excess(self, key, src, sources, dt):
        baseline = self.source_baselines[key].get(src)
        return sources[src][key] / dt - (baseline.mean if baseline else 0.0)

    def classify(self, flagged, sources, dt):
        if not flagged or not sources:
            return None
        if flagged & {"new_flows", "entropy"}:
            src = max(sources, key=lambda s: (self.excess("new_flows", s, sources, dt), len(sources[s]["ports"])))
            return "port_scan", src, sources[src]["in_port"]
        src = max(sources, key=lambda s: self.excess("packets", s, sources, dt))
        proto = sources[src]["proto"].most_common(1)[0][0]
        return FLOOD_KIND.get(proto, "flood"), src, sources[src]["in_port"]


def entropy(counts):
    total = sum(counts.values())
    if total == 0:
        return 0.0
    return -sum((c / total) * math.log2(c / total) for c in counts.values() if c)


def extract_features(flows, dt):
    sources, ports = {}, Counter()
    packets = new_flows = 0
    for flow in flows:
        match = flow["match"]
        if (flow["table_id"] != config.FORWARD_TABLE or flow["priority"] == 0
                or match.get("in_port") == config.UPLINK_PORT or "ipv4_dst" not in match
                or ipaddress.ip_address(match["ipv4_dst"]) not in PROTECTED):
            continue
        src = sources.setdefault(match["ipv4_src"], {"packets": 0, "new_flows": 0, "ports": set(),
                                                     "proto": Counter(), "in_port": match["in_port"]})
        src["packets"] += flow["delta_packets"]
        src["new_flows"] += flow["new"]
        src["proto"][match["ip_proto"]] += flow["delta_packets"]
        packets += flow["delta_packets"]
        new_flows += flow["new"]
        port = match.get("tcp_dst", match.get("udp_dst"))
        if port is not None and (flow["new"] or flow["delta_packets"] > 0):
            ports[port] += 1
            src["ports"].add(port)
    values = {"pps": packets / dt, "new_flows": new_flows / dt, "entropy": entropy(ports)}
    return values, sources
