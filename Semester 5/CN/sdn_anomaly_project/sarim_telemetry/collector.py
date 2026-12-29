import json
import time
from pathlib import Path

import psutil
from os_ken.base import app_manager
from os_ken.controller import ofp_event
from os_ken.controller.handler import DEAD_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from os_ken.lib import hub
from os_ken.ofproto import ofproto_v1_3
from prometheus_client import Counter, Gauge, start_http_server

import config
from sarim_telemetry.events import EventFlowSnapshot

PORT_RX_PPS = Gauge("sdn_port_rx_pps", "Port receive packets per second", ["dpid", "port"])
PORT_TX_PPS = Gauge("sdn_port_tx_pps", "Port transmit packets per second", ["dpid", "port"])
PORT_RX_BPS = Gauge("sdn_port_rx_bps", "Port receive bits per second", ["dpid", "port"])
PORT_TX_BPS = Gauge("sdn_port_tx_bps", "Port transmit bits per second", ["dpid", "port"])
FLOW_ENTRIES = Gauge("sdn_flow_entries", "Installed flow entries", ["dpid"])
INGRESS_PPS = Gauge("sdn_ingress_pps", "Host ingress packets per second from flow counters", ["dpid"])
INGRESS_BPS = Gauge("sdn_ingress_bps", "Host ingress bits per second from flow counters", ["dpid"])
NEW_FLOWS = Gauge("sdn_new_flows_per_sec", "New host ingress flows per second", ["dpid"])
PACKET_INS = Counter("sdn_packet_in", "Packet-in messages received", ["dpid"])
STATS_MESSAGES = Counter("sdn_openflow_stats_messages", "OpenFlow statistics messages", ["direction"])
STATS_RATE = Gauge("sdn_openflow_stats_messages_per_sec", "OpenFlow statistics messages per second")
STATS_RTT = Gauge("sdn_stats_rtt_seconds", "Flow statistics request to reply time", ["dpid"])
CPU = Gauge("sdn_controller_cpu_percent", "Controller process CPU percent")
POLL_INTERVAL = Gauge("sdn_poll_interval_seconds", "Configured polling interval")


class Collector(app_manager.OSKenApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
    _EVENTS = [EventFlowSnapshot]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.interval = config.POLL_INTERVAL
        self.datapaths = {}
        self.flow_prev, self.flow_ts, self.flow_parts = {}, {}, {}
        self.port_prev, self.port_ts, self.port_parts = {}, {}, {}
        self.sent_at, self.rtts, self.flow_counts = {}, {}, {}
        self.message_count = 0
        self.packet_in_count = 0
        self.process = psutil.Process()
        self.process.cpu_percent(None)
        out = Path(config.RESULTS_DIR)
        out.mkdir(parents=True, exist_ok=True)
        self.log = open(out / "polling.jsonl", "a")
        start_http_server(config.PROMETHEUS_PORT)
        POLL_INTERVAL.set(self.interval)
        self.poller = hub.spawn(self.poll_loop)

    def forget(self, dpid):
        for store in (self.flow_prev, self.flow_ts, self.flow_parts, self.port_prev, self.port_ts,
                      self.port_parts, self.sent_at, self.rtts, self.flow_counts):
            store.pop(dpid, None)

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def state_change(self, ev):
        dp = ev.datapath
        if dp.id is None:
            return
        self.forget(dp.id)
        if ev.state == MAIN_DISPATCHER:
            self.datapaths[dp.id] = dp
        else:
            self.datapaths.pop(dp.id, None)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in(self, ev):
        self.packet_in_count += 1
        PACKET_INS.labels(str(ev.msg.datapath.id)).inc()

    def request(self, dp):
        ofp, parser = dp.ofproto, dp.ofproto_parser
        self.sent_at[dp.id] = time.time()
        dp.send_msg(parser.OFPFlowStatsRequest(dp, 0, ofp.OFPTT_ALL, ofp.OFPP_ANY, ofp.OFPG_ANY, 0, 0,
                                               parser.OFPMatch()))
        dp.send_msg(parser.OFPPortStatsRequest(dp, 0, ofp.OFPP_ANY))
        self.message_count += 2
        STATS_MESSAGES.labels("request").inc(2)

    def poll_loop(self):
        last = time.time()
        while True:
            for dp in list(self.datapaths.values()):
                self.request(dp)
            hub.sleep(self.interval)
            now = time.time()
            elapsed = max(now - last, 1e-6)
            last = now
            rate = self.message_count / elapsed
            packet_in_rate = self.packet_in_count / elapsed
            self.message_count = self.packet_in_count = 0
            cpu = self.process.cpu_percent(None)
            STATS_RATE.set(rate)
            CPU.set(cpu)
            rtts = list(self.rtts.values())
            row = {"ts": now, "interval": self.interval, "switches": len(self.datapaths),
                   "stats_msgs_per_sec": rate, "packet_in_per_sec": packet_in_rate, "cpu_percent": cpu,
                   "flow_entries": sum(self.flow_counts.values()),
                   "rtt_ms": 1000 * sum(rtts) / len(rtts) if rtts else None}
            self.log.write(json.dumps(row) + "\n")
            self.log.flush()

    def collect_parts(self, store, msg):
        self.message_count += 1
        STATS_MESSAGES.labels("reply").inc()
        store.setdefault(msg.datapath.id, []).extend(msg.body)
        if msg.flags & msg.datapath.ofproto.OFPMPF_REPLY_MORE:
            return None
        return store.pop(msg.datapath.id)

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def flow_reply(self, ev):
        body = self.collect_parts(self.flow_parts, ev.msg)
        if body is None:
            return
        dpid, now = ev.msg.datapath.id, time.time()
        if dpid in self.sent_at:
            self.rtts[dpid] = now - self.sent_at[dpid]
            STATS_RTT.labels(str(dpid)).set(self.rtts[dpid])
        prev, prev_ts = self.flow_prev.get(dpid), self.flow_ts.get(dpid)
        current, flows = {}, []
        for stat in body:
            match = dict(stat.match.items())
            key = (stat.table_id, stat.priority, stat.cookie, tuple(sorted(match.items())))
            current[key] = (stat.packet_count, stat.byte_count)
            if prev is None:
                continue
            old = prev.get(key)
            new = old is None or stat.packet_count < old[0]
            flows.append({"table_id": stat.table_id, "cookie": stat.cookie, "priority": stat.priority,
                          "match": match, "packets": stat.packet_count, "bytes": stat.byte_count,
                          "delta_packets": stat.packet_count - (0 if new else old[0]),
                          "delta_bytes": stat.byte_count - (0 if new else old[1]), "new": new})
        self.flow_prev[dpid], self.flow_ts[dpid], self.flow_counts[dpid] = current, now, len(body)
        FLOW_ENTRIES.labels(str(dpid)).set(len(body))
        if prev is None:
            return
        dt = max(now - prev_ts, 1e-6)
        ingress = [f for f in flows if f["table_id"] == config.FORWARD_TABLE and f["priority"] > 0
                   and f["match"].get("in_port") != config.UPLINK_PORT]
        INGRESS_PPS.labels(str(dpid)).set(sum(f["delta_packets"] for f in ingress) / dt)
        INGRESS_BPS.labels(str(dpid)).set(8 * sum(f["delta_bytes"] for f in ingress) / dt)
        NEW_FLOWS.labels(str(dpid)).set(sum(f["new"] for f in ingress) / dt)
        self.send_event_to_observers(EventFlowSnapshot(dpid, now, dt, flows))

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def port_reply(self, ev):
        body = self.collect_parts(self.port_parts, ev.msg)
        if body is None:
            return
        dp, now = ev.msg.datapath, time.time()
        prev, prev_ts = self.port_prev.get(dp.id), self.port_ts.get(dp.id)
        current = {}
        for stat in body:
            if stat.port_no > dp.ofproto.OFPP_MAX:
                continue
            current[stat.port_no] = (stat.rx_packets, stat.tx_packets, stat.rx_bytes, stat.tx_bytes)
            if prev is None or stat.port_no not in prev:
                continue
            dt = max(now - prev_ts, 1e-6)
            rx_p, tx_p, rx_b, tx_b = (max(0, c - o) / dt for c, o in zip(current[stat.port_no], prev[stat.port_no]))
            labels = (str(dp.id), str(stat.port_no))
            PORT_RX_PPS.labels(*labels).set(rx_p)
            PORT_TX_PPS.labels(*labels).set(tx_p)
            PORT_RX_BPS.labels(*labels).set(8 * rx_b)
            PORT_TX_BPS.labels(*labels).set(8 * tx_b)
        self.port_prev[dp.id], self.port_ts[dp.id] = current, now
