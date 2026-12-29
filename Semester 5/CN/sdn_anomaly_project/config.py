import os

CONTROLLER_IP = "127.0.0.1"
CONTROLLER_PORT = 6653
PROMETHEUS_PORT = 8000

SWITCHES = {"s1": 1, "s2": 2, "s3": 3}
UPLINK_PORT = 1

ROUTERS = {
    "r1": {
        "r1-eth0": ("10.27.10.1/24", "s1"),
        "r1-eth1": ("10.27.254.1/30", "r2"),
    },
    "r2": {
        "r2-eth0": ("10.27.254.2/30", "r1"),
        "r2-eth1": ("10.27.20.1/24", "s2"),
        "r2-eth2": ("10.27.30.1/24", "s3"),
    },
}

STATIC_ROUTES = {
    "r1": [("10.27.20.0/24", "10.27.254.2"), ("10.27.30.0/24", "10.27.254.2")],
    "r2": [("10.27.10.0/24", "10.27.254.1")],
}

HOSTS = {
    "h1": ("10.27.10.11/24", "10.27.10.1", "s1"),
    "h2": ("10.27.10.12/24", "10.27.10.1", "s1"),
    "att": ("10.27.10.66/24", "10.27.10.1", "s1"),
    "srv1": ("10.27.20.10/24", "10.27.20.1", "s2"),
    "srv2": ("10.27.20.11/24", "10.27.20.1", "s2"),
    "mon": ("10.27.30.10/24", "10.27.30.1", "s3"),
}

PROTECTED_SUBNET = "10.27.20.0/24"
DETECT_DPIDS = (1,)

POLL_INTERVALS = (1, 2, 5)
LOSS_LEVELS = (0, 2, 5)
REPETITIONS = 3
NORMAL_RUNS = 10

ATTACK_TARGET = "10.27.20.10"
ATTACK_RATES = {
    "syn_flood": {"low": 100, "medium": 500, "high": 2000},
    "udp_flood": {"low": 100, "medium": 500, "high": 2000},
    "port_scan": {"low": 20, "medium": 100, "high": 400},
}

WARMUP_SECONDS = 30
PRE_ATTACK_SECONDS = 15
ATTACK_SECONDS = 20
COOLDOWN_SECONDS = 20

FLOW_IDLE_TIMEOUT = 15
FORWARD_TABLE = 1
MITIGATION_TABLE = 0
MITIGATION_COOKIE = 0x27
MITIGATION_PRIORITY = 100
MITIGATION_SECONDS = 60
METER_PPS = 20

EWMA_ALPHA = 0.2
EWMA_FLAGGED_ALPHA = 0.01
EWMA_CLIP = 2.0
Z_THRESHOLD = 4.0
STD_FLOOR = {"pps": 10.0, "new_flows": 1.0, "entropy": 0.25}
MIN_DELTA = {"pps": 50.0, "new_flows": 5.0, "entropy": 1.0}

POLL_INTERVAL = float(os.environ.get("POLL_INTERVAL", "2"))
MITIGATION_MODE = os.environ.get("MITIGATION_MODE", "drop")
RESULTS_DIR = os.environ.get("RESULTS_DIR", "results/live")
