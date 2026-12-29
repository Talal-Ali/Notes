from os_ken.base import app_manager
from os_ken.controller import ofp_event
from os_ken.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from os_ken.lib.packet import ether_types, ethernet, ipv4, packet, tcp, udp
from os_ken.ofproto import ofproto_v1_3

import config


class Forwarding(app_manager.OSKenApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.mac_to_port = {}

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features(self, ev):
        dp = ev.msg.datapath
        ofp, parser = dp.ofproto, dp.ofproto_parser
        self.mac_to_port[dp.id] = {}
        dp.send_msg(parser.OFPFlowMod(dp, command=ofp.OFPFC_DELETE, table_id=ofp.OFPTT_ALL,
                                      out_port=ofp.OFPP_ANY, out_group=ofp.OFPG_ANY))
        dp.send_msg(parser.OFPFlowMod(dp, table_id=config.MITIGATION_TABLE, priority=0, match=parser.OFPMatch(),
                                      instructions=[parser.OFPInstructionGotoTable(config.FORWARD_TABLE)]))
        miss = [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)]
        self.add_flow(dp, 0, parser.OFPMatch(), miss, 0)

    def add_flow(self, dp, priority, match, actions, idle_timeout):
        parser, ofp = dp.ofproto_parser, dp.ofproto
        inst = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
        dp.send_msg(parser.OFPFlowMod(dp, table_id=config.FORWARD_TABLE, priority=priority, match=match,
                                      instructions=inst, idle_timeout=idle_timeout))

    def flow_match(self, parser, in_port, eth, pkt):
        ip = pkt.get_protocol(ipv4.ipv4)
        if ip is None:
            return 5, parser.OFPMatch(in_port=in_port, eth_src=eth.src, eth_dst=eth.dst, eth_type=eth.ethertype)
        fields = dict(in_port=in_port, eth_src=eth.src, eth_dst=eth.dst, eth_type=ether_types.ETH_TYPE_IP,
                      ipv4_src=ip.src, ipv4_dst=ip.dst, ip_proto=ip.proto)
        l4_tcp = pkt.get_protocol(tcp.tcp)
        l4_udp = pkt.get_protocol(udp.udp)
        if l4_tcp:
            fields["tcp_dst"] = l4_tcp.dst_port
        elif l4_udp:
            fields["udp_dst"] = l4_udp.dst_port
        return 10, parser.OFPMatch(**fields)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in(self, ev):
        msg = ev.msg
        dp = msg.datapath
        ofp, parser = dp.ofproto, dp.ofproto_parser
        in_port = msg.match["in_port"]
        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if eth is None or eth.ethertype in (ether_types.ETH_TYPE_LLDP, ether_types.ETH_TYPE_IPV6):
            return

        table = self.mac_to_port.setdefault(dp.id, {})
        table[eth.src] = in_port
        out_port = table.get(eth.dst, ofp.OFPP_FLOOD)
        actions = [parser.OFPActionOutput(out_port)]

        if out_port != ofp.OFPP_FLOOD:
            priority, match = self.flow_match(parser, in_port, eth, pkt)
            self.add_flow(dp, priority, match, actions, config.FLOW_IDLE_TIMEOUT)

        data = msg.data if msg.buffer_id == ofp.OFP_NO_BUFFER else None
        dp.send_msg(parser.OFPPacketOut(dp, buffer_id=msg.buffer_id, in_port=in_port, actions=actions, data=data))
