import itertools
import json
import math
import time
from pathlib import Path

from os_ken.base import app_manager
from os_ken.controller import ofp_event
from os_ken.controller.handler import DEAD_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from os_ken.lib.packet import ether_types
from os_ken.ofproto import ofproto_v1_3
from prometheus_client import Counter, Gauge

import config
from mawavia_detection.detector import Detector, extract_features
from sarim_telemetry.events import EventFlowSnapshot

FEATURE = Gauge("sdn_detector_value", "Detector feature value", ["dpid", "metric"])
ZSCORE = Gauge("sdn_detector_zscore", "Detector z-score", ["dpid", "metric"])
ANOMALOUS = Gauge("sdn_detector_anomalous", "Current observation flagged", ["dpid"])
ALERTS = Counter("sdn_alerts", "Anomaly alerts raised", ["dpid", "kind"])
MITIGATIONS = Gauge("sdn_mitigations_active", "Active mitigation rules", ["dpid"])
MITIGATED_PPS = Gauge("sdn_mitigated_pps", "Packets per second hitting mitigation rules", ["dpid"])
REMOVED_REASON = {0: "idle_timeout", 1: "hard_timeout", 2: "delete", 3: "group_delete", 4: "meter_delete"}


class Response(app_manager.OSKenApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.datapaths, self.detectors, self.active, self.barriers = {}, {}, {}, {}
        self.meter_ids = itertools.count(1)
        self.alert_ids = itertools.count(1)
        self.warmup = max(10, math.ceil(config.WARMUP_SECONDS / config.POLL_INTERVAL))
        out = Path(config.RESULTS_DIR)
        out.mkdir(parents=True, exist_ok=True)
        self.alert_log = open(out / "alerts.jsonl", "a")
        self.observations = open(out / "observations.jsonl", "a")

    @staticmethod
    def write(handle, row):
        handle.write(json.dumps(row) + "\n")
        handle.flush()

    def refresh_gauge(self, dpid):
        MITIGATIONS.labels(str(dpid)).set(sum(1 for d, _ in self.active if d == dpid))

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def state_change(self, ev):
        dp = ev.datapath
        if dp.id is None:
            return
        for key in [k for k in self.active if k[0] == dp.id]:
            del self.active[key]
        if ev.state == MAIN_DISPATCHER:
            self.datapaths[dp.id] = dp
            self.detectors[dp.id] = Detector(self.warmup)
        else:
            self.datapaths.pop(dp.id, None)
            self.detectors.pop(dp.id, None)
        self.refresh_gauge(dp.id)

    @set_ev_cls(EventFlowSnapshot)
    def on_snapshot(self, ev):
        detector = self.detectors.get(ev.dpid)
        if ev.dpid not in config.DETECT_DPIDS or detector is None:
            return
        values, sources = extract_features(ev.flows, ev.dt)
        flagged, scores = detector.observe(values, sources, ev.dt)
        verdict = detector.classify(flagged, sources, ev.dt)
        dpid = str(ev.dpid)
        for metric, value in values.items():
            FEATURE.labels(dpid, metric).set(value)
            ZSCORE.labels(dpid, metric).set(scores[metric])
        ANOMALOUS.labels(dpid).set(1 if flagged else 0)
        mitigated = sum(f["delta_packets"] for f in ev.flows if f["cookie"] == config.MITIGATION_COOKIE)
        MITIGATED_PPS.labels(dpid).set(mitigated / ev.dt)
        self.write(self.observations, {"ts": ev.ts, "dpid": ev.dpid, "dt": ev.dt, "ready": detector.ready, **values,
                                       **{f"z_{m}": s for m, s in scores.items()}, "flagged": sorted(flagged),
                                       "kind": verdict[0] if verdict else None, "src": verdict[1] if verdict else None})
        self.check_effect(ev, sources)
        if verdict:
            self.alert(ev, verdict, values, flagged)

    def alert(self, ev, verdict, values, flagged):
        kind, src, in_port = verdict
        key = (ev.dpid, src)
        if key in self.active:
            return
        entry = {"alert_id": next(self.alert_ids), "dpid": ev.dpid, "src": src, "in_port": in_port, "kind": kind,
                 "mode": config.MITIGATION_MODE, "alert_ts": ev.ts, "installed_ts": None, "effective_ts": None}
        self.active[key] = entry
        ALERTS.labels(str(ev.dpid), kind).inc()
        self.write(self.alert_log, {"event": "alert", "ts": ev.ts, **entry, **values, "flagged": sorted(flagged)})
        self.mitigate(entry)

    def mitigate(self, entry):
        dp = self.datapaths.get(entry["dpid"])
        if dp is None:
            return
        ofp, parser = dp.ofproto, dp.ofproto_parser
        match = parser.OFPMatch(in_port=entry["in_port"], eth_type=ether_types.ETH_TYPE_IP, ipv4_src=entry["src"])
        instructions = []
        if entry["mode"] == "meter":
            entry["meter_id"] = next(self.meter_ids)
            dp.send_msg(parser.OFPMeterMod(dp, command=ofp.OFPMC_ADD, flags=ofp.OFPMF_PKTPS,
                                           meter_id=entry["meter_id"],
                                           bands=[parser.OFPMeterBandDrop(rate=config.METER_PPS, burst_size=0)]))
            instructions = [parser.OFPInstructionMeter(entry["meter_id"], ofp.OFPIT_METER),
                            parser.OFPInstructionGotoTable(config.FORWARD_TABLE)]
        dp.send_msg(parser.OFPFlowMod(dp, cookie=config.MITIGATION_COOKIE, table_id=config.MITIGATION_TABLE,
                                      priority=config.MITIGATION_PRIORITY, match=match, instructions=instructions,
                                      hard_timeout=config.MITIGATION_SECONDS, flags=ofp.OFPFF_SEND_FLOW_REM))
        barrier = parser.OFPBarrierRequest(dp)
        dp.set_xid(barrier)
        self.barriers[(dp.id, barrier.xid)] = (entry["dpid"], entry["src"])
        dp.send_msg(barrier)
        self.refresh_gauge(entry["dpid"])

    @set_ev_cls(ofp_event.EventOFPBarrierReply, MAIN_DISPATCHER)
    def barrier_reply(self, ev):
        key = self.barriers.pop((ev.msg.datapath.id, ev.msg.xid), None)
        entry = self.active.get(key)
        if entry is None:
            return
        entry["installed_ts"] = time.time()
        self.write(self.alert_log, {"event": "installed", "ts": entry["installed_ts"], "alert_id": entry["alert_id"],
                                 "dpid": entry["dpid"], "src": entry["src"], "mode": entry["mode"],
                                 "install_latency": entry["installed_ts"] - entry["alert_ts"]})

    def pending(self, dpid):
        return [e for (d, _), e in self.active.items()
                if d == dpid and e["installed_ts"] is not None and e["effective_ts"] is None]

    def verify(self, entry, ts, window_start, forwarded):
        limit = config.METER_PPS * 1.5 if entry["mode"] == "meter" else 1.0
        if window_start < entry["installed_ts"] or forwarded > limit:
            return
        entry["effective_ts"] = ts
        self.write(self.alert_log, {"event": "effective", "ts": ts, "alert_id": entry["alert_id"],
                                    "dpid": entry["dpid"], "src": entry["src"], "mode": entry["mode"],
                                    "forwarded_pps": forwarded, "mitigation_time": ts - entry["alert_ts"]})

    def check_effect(self, ev, sources):
        entries = self.pending(ev.dpid)
        for entry in entries:
            if entry["mode"] == "drop":
                self.verify(entry, ev.ts, ev.ts - ev.dt, sources.get(entry["src"], {}).get("packets", 0) / ev.dt)
        dp = self.datapaths.get(ev.dpid)
        if dp and any(e["mode"] == "meter" for e in entries):
            dp.send_msg(dp.ofproto_parser.OFPMeterStatsRequest(dp, 0, dp.ofproto.OFPM_ALL))

    @set_ev_cls(ofp_event.EventOFPMeterStatsReply, MAIN_DISPATCHER)
    def meter_reply(self, ev):
        now = time.time()
        meters = {e.get("meter_id"): e for e in self.pending(ev.msg.datapath.id)}
        for stat in ev.msg.body:
            entry = meters.get(stat.meter_id)
            if entry is None:
                continue
            sample = (now, stat.packet_in_count, sum(band.packet_band_count for band in stat.band_stats))
            previous, entry["meter_sample"] = entry.get("meter_sample"), sample
            if previous is None:
                continue
            forwarded = ((sample[1] - previous[1]) - (sample[2] - previous[2])) / max(sample[0] - previous[0], 1e-6)
            self.verify(entry, now, previous[0], forwarded)

    @set_ev_cls(ofp_event.EventOFPFlowRemoved, MAIN_DISPATCHER)
    def flow_removed(self, ev):
        msg = ev.msg
        dp = msg.datapath
        if msg.cookie != config.MITIGATION_COOKIE:
            return
        entry = self.active.pop((dp.id, msg.match.get("ipv4_src")), None)
        if entry is None:
            return
        if entry.get("meter_id"):
            dp.send_msg(dp.ofproto_parser.OFPMeterMod(dp, command=dp.ofproto.OFPMC_DELETE, meter_id=entry["meter_id"]))
        self.write(self.alert_log, {"event": "removed", "ts": time.time(), "alert_id": entry["alert_id"],
                                 "dpid": dp.id, "src": entry["src"], "reason": REMOVED_REASON.get(msg.reason),
                                 "packets": msg.packet_count, "bytes": msg.byte_count})
        self.refresh_gauge(dp.id)
