from mininet.link import TCLink
from mininet.net import Mininet
from mininet.node import Node, OVSSwitch, RemoteController
from mininet.topo import Topo

import config


class LinuxRouter(Node):
    def config(self, **params):
        super().config(**params)
        self.cmd("sysctl -w net.ipv4.ip_forward=1")

    def terminate(self):
        self.cmd("sysctl -w net.ipv4.ip_forward=0")
        super().terminate()


class LabTopo(Topo):
    def build(self, loss=0):
        for name, dpid in config.SWITCHES.items():
            self.addSwitch(name, dpid=f"{dpid:016x}", protocols="OpenFlow13")

        for name in config.ROUTERS:
            self.addNode(name, cls=LinuxRouter, ip=None)

        for router, interfaces in config.ROUTERS.items():
            for intf, (ip, peer) in interfaces.items():
                if peer in config.SWITCHES:
                    self.addLink(router, peer, intfName1=intf, params1={"ip": ip}, port2=config.UPLINK_PORT)

        r1_intf, (r1_ip, _) = next((i, v) for i, v in config.ROUTERS["r1"].items() if v[1] == "r2")
        r2_intf, (r2_ip, _) = next((i, v) for i, v in config.ROUTERS["r2"].items() if v[1] == "r1")
        self.addLink("r1", "r2", cls=TCLink, loss=loss or None,
                     intfName1=r1_intf, intfName2=r2_intf,
                     params1={"ip": r1_ip}, params2={"ip": r2_ip})

        for name, (ip, gateway, switch) in config.HOSTS.items():
            self.addHost(name, ip=ip, defaultRoute=f"via {gateway}")
            self.addLink(name, switch)


def build_network(loss=0, datapath="kernel"):
    net = Mininet(
        topo=LabTopo(loss=loss),
        switch=lambda name, **kw: OVSSwitch(name, datapath=datapath, **kw),
        controller=None,
        autoSetMacs=True,
    )
    net.addController("c0", controller=RemoteController, ip=config.CONTROLLER_IP, port=config.CONTROLLER_PORT)
    return net


def configure_network(net):
    for node in net.hosts:
        node.cmd("sysctl -w net.ipv6.conf.all.disable_ipv6=1")
        node.cmd("sysctl -w net.ipv6.conf.default.disable_ipv6=1")
        for intf in node.intfNames():
            if intf != "lo":
                node.cmd(f"ethtool -K {intf} tx off")
    for router, interfaces in config.ROUTERS.items():
        for intf, (ip, _) in interfaces.items():
            net[router].cmd(f"ip addr flush dev {intf} && ip addr add {ip} dev {intf} && ip link set {intf} up")
    for router, routes in config.STATIC_ROUTES.items():
        for prefix, via in routes:
            net[router].cmd(f"ip route replace {prefix} via {via}")
