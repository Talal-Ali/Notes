import argparse
import csv
import heapq
import os
import random
from types import SimpleNamespace

DATA, ACK = 0, 1
PROP_DELAY = 10.0
EXTRA_DELAY = (10.0, 40.0)


def checksum(b):
    if len(b) % 2:
        b += b"\0"
    s = 0
    for i in range(0, len(b), 2):
        s += (b[i] << 8) + b[i + 1]
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def make_pkt(kind, seq, data=b""):
    body = bytes([kind, seq]) + data
    return body + checksum(body).to_bytes(2, "big")


def is_corrupt(pkt):
    return checksum(pkt[:-2]) != int.from_bytes(pkt[-2:], "big")


def log(event, msg):
    g.out(f"[{g.now:8.2f} ms] {event:<10} {msg}")


def schedule(delay, func, *args):
    g.count += 1
    heapq.heappush(g.events, (g.now + delay, g.count, func, args))


def start_timer(key):
    g.timers[key] = g.timers.get(key, 0) + 1
    schedule(g.cfg.timeout, timer_fired, key, g.timers[key])


def stop_timer(key):
    g.timers[key] = g.timers.get(key, 0) + 1


def timer_fired(key, version):
    if g.timers.get(key) != version:
        return
    if g.cfg.protocol == "gbn":
        gbn_timeout()
    else:
        sr_timeout(key)


def udt_send(pkt, to, desc):
    if g.rng.random() < g.cfg.loss:
        g.stats["lost"] += 1
        log("LOSS", desc)
        return
    if g.rng.random() < g.cfg.corrupt:
        bit = g.rng.randrange(len(pkt) * 8)
        pkt = bytearray(pkt)
        pkt[bit // 8] ^= 1 << (bit % 8)
        pkt = bytes(pkt)
        g.stats["corrupted"] += 1
        log("CORRUPT", f"{desc} (bit {bit} flipped)")
    delay = PROP_DELAY
    if g.rng.random() < g.cfg.delay:
        extra = g.rng.uniform(*EXTRA_DELAY)
        delay += extra
        g.stats["delayed"] += 1
        log("DELAY", f"{desc} +{extra:.1f} ms")
    arrival = max(g.now + delay, g.last_arrival[to])
    g.last_arrival[to] = arrival
    schedule(arrival - g.now, arrive, to, pkt)


def arrive(to, pkt):
    gbn = g.cfg.protocol == "gbn"
    if to == "receiver":
        gbn_receive(pkt) if gbn else sr_receive(pkt)
    else:
        gbn_ack(pkt) if gbn else sr_ack(pkt)


def send_data(i, retransmit=False):
    seq = i % g.M
    g.stats["sent"] += 1
    if retransmit:
        g.stats["retransmissions"] += 1
    log("RETRANSMIT" if retransmit else "SEND",
        f"DATA seq={seq} (pkt {i})  window: base={g.base % g.M} nextseqnum={g.next % g.M}")
    udt_send(make_pkt(DATA, seq, f"pkt-{i}".encode()), "receiver", f"DATA seq={seq} (pkt {i})")


def send_ack(seq, reason):
    g.stats["acks"] += 1
    log("ACK SEND", f"ACK {seq} ({reason})")
    udt_send(make_pkt(ACK, seq), "sender", f"ACK {seq}")


def deliver(data, i):
    if data != f"pkt-{i}".encode():
        g.stats["errors"] += 1
    g.stats["delivered"] += 1
    log("DELIVER", data.decode())


def gbn_send_window():
    while g.next < g.base + g.cfg.window and g.next < g.cfg.packets:
        send_data(g.next)
        if g.base == g.next:
            start_timer("gbn")
        g.next += 1


def gbn_ack(pkt):
    if is_corrupt(pkt):
        log("CORRUPT", "ACK failed checksum, ignored")
        return
    seq = pkt[1]
    log("ACK RECV", f"ACK {seq}")
    k = (seq - g.base) % g.M
    if k >= g.next - g.base:
        log("IGNORE", f"duplicate ACK {seq}")
        return
    g.base += k + 1
    log("WINDOW", f"cumulative ACK up to pkt {g.base - 1}, base={g.base % g.M}")
    if g.base == g.next:
        stop_timer("gbn")
    else:
        start_timer("gbn")
    gbn_send_window()


def gbn_timeout():
    g.stats["timeouts"] += 1
    log("TIMEOUT", f"resending all outstanding pkts {g.base}..{g.next - 1}")
    start_timer("gbn")
    for i in range(g.base, g.next):
        send_data(i, retransmit=True)


def gbn_receive(pkt):
    last = (g.expected - 1) % g.M
    if is_corrupt(pkt):
        log("CORRUPT", "DATA failed checksum, discarded")
        send_ack(last, "last in-order")
        return
    seq = pkt[1]
    log("RECV", f"DATA seq={seq} (expected seq={g.expected % g.M})")
    if seq == g.expected % g.M:
        deliver(pkt[2:-2], g.expected)
        g.expected += 1
        send_ack(seq, "cumulative")
    else:
        log("DISCARD", f"out-of-order seq={seq}")
        send_ack(last, "last in-order")


def sr_send_window():
    while g.next < g.base + g.cfg.window and g.next < g.cfg.packets:
        send_data(g.next)
        start_timer(g.next)
        g.next += 1


def sr_ack(pkt):
    if is_corrupt(pkt):
        log("CORRUPT", "ACK failed checksum, ignored")
        return
    seq = pkt[1]
    i = g.base + (seq - g.base) % g.M
    log("ACK RECV", f"ACK {seq}")
    if i >= g.next or i in g.acked:
        log("IGNORE", f"duplicate ACK {seq}")
        return
    g.acked.add(i)
    stop_timer(i)
    log("MARK", f"pkt {i} ACKed, its timer stopped")
    if i == g.base:
        while g.base in g.acked:
            g.acked.remove(g.base)
            g.base += 1
        log("WINDOW", f"sender base={g.base % g.M} (pkt {g.base})")
        sr_send_window()


def sr_timeout(i):
    g.stats["timeouts"] += 1
    log("TIMEOUT", f"pkt {i} timer expired, resending only pkt {i}")
    send_data(i, retransmit=True)
    start_timer(i)


def sr_receive(pkt):
    if is_corrupt(pkt):
        log("CORRUPT", "DATA failed checksum, discarded")
        return
    seq = pkt[1]
    k = (seq - g.expected) % g.M
    log("RECV", f"DATA seq={seq} (rcv_base={g.expected % g.M})")
    if k < g.cfg.window:
        send_ack(seq, "individual")
        i = g.expected + k
        if i not in g.buffer:
            g.buffer[i] = pkt[2:-2]
            if k > 0:
                log("BUFFER", f"out-of-order pkt {i} buffered")
        while g.expected in g.buffer:
            deliver(g.buffer.pop(g.expected), g.expected)
            g.expected += 1
            log("WINDOW", f"receiver rcv_base={g.expected % g.M}")
    elif k >= g.M - g.cfg.window:
        send_ack(seq, "already received, re-ACK")
    else:
        log("DISCARD", f"seq={seq} outside window")


def run(cfg, out=print):
    global g
    M = 2 ** cfg.bits
    if cfg.protocol == "gbn" and cfg.window > M - 1:
        raise SystemExit(f"GBN needs N <= 2^k - 1 = {M - 1}")
    if cfg.protocol == "sr" and cfg.window > M // 2:
        raise SystemExit(f"SR needs N <= 2^(k-1) = {M // 2}")

    g = SimpleNamespace(
        cfg=cfg, M=M, out=out, rng=random.Random(cfg.seed),
        now=0.0, events=[], count=0, timers={},
        last_arrival={"receiver": 0.0, "sender": 0.0},
        base=0, next=0, acked=set(), expected=0, buffer={},
        stats=dict(sent=0, retransmissions=0, delivered=0, acks=0, timeouts=0,
                   lost=0, corrupted=0, delayed=0, errors=0),
    )

    log("START", f"{cfg.protocol.upper()} packets={cfg.packets} N={cfg.window} k={cfg.bits} "
                 f"loss={cfg.loss} corrupt={cfg.corrupt} delay={cfg.delay} timeout={cfg.timeout}")
    gbn_send_window() if cfg.protocol == "gbn" else sr_send_window()
    while g.base < cfg.packets:
        g.now, _, func, args = heapq.heappop(g.events)
        func(*args)
        if g.now > 1e7:
            raise SystemExit("simulation not finishing, channel too unreliable")
    log("DONE", f"all {cfg.packets} packets ACKed")

    s = g.stats
    s["time"] = round(g.now, 2)
    s["throughput"] = round(s["delivered"] / (g.now / 1000), 1)
    return s


def print_summary(cfg, s, out=print):
    out(f"\n--- {cfg.protocol.upper()} summary ---")
    out(f"packets transmitted : {s['sent']}")
    out(f"retransmissions     : {s['retransmissions']}")
    out(f"timeouts            : {s['timeouts']}")
    out(f"delivered           : {s['delivered']}/{cfg.packets} (order errors: {s['errors']})")
    out(f"ACKs sent           : {s['acks']}")
    out(f"lost/corrupt/delayed: {s['lost']}/{s['corrupted']}/{s['delayed']}")
    out(f"execution time      : {s['time']} ms (simulated)")
    out(f"throughput          : {s['throughput']} packets/s")


SCENARIOS = [
    ("A: Reliable", 0.0, 0.0, 0.0),
    ("B: Loss 0.10", 0.10, 0.0, 0.0),
    ("C: Mixed", 0.05, 0.05, 0.10),
]


def experiments(cfg):
    os.makedirs("thoery_2_output/logs", exist_ok=True)
    rows = []
    for name, loss, corrupt, delay in SCENARIOS:
        for proto in ("gbn", "sr"):
            c = argparse.Namespace(**vars(cfg))
            c.protocol, c.packets, c.window, c.bits = proto, 200, 4, 3
            c.loss, c.corrupt, c.delay = loss, corrupt, delay
            with open(f"thoery_2_output/logs/{proto}_{name[0]}.log", "w") as f:
                write = lambda line: f.write(line + "\n")
                s = run(c, write)
                print_summary(c, s, write)
            rows.append([name, proto.upper(), s["sent"], s["retransmissions"],
                         s["delivered"], s["time"], s["throughput"]])

    header = ["Scenario", "Protocol", "Transmitted", "Retransmissions",
              "Delivered", "Time (ms)", "Throughput (pkt/s)"]
    print("\n" + " | ".join(f"{h:<15}" for h in header))
    print("-" * 125)
    for r in rows:
        print(" | ".join(f"{str(v):<15}" for v in r))

    with open("thoery_2_output/results.csv", "w", newline="") as f:
        csv.writer(f).writerows([header] + rows)
    plot(rows)


def plot(rows):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    names = [r[0] for r in rows if r[1] == "GBN"]
    x = range(len(names))
    fig, axes = plt.subplots(1, 3, figsize=(14, 4.6))
    for ax, col, title in zip(axes, [2, 3, 6], ["Packets transmitted", "Retransmissions",
                                               "Throughput (packets/s)"]):
        for j, (proto, color) in enumerate([("GBN", "#2a78d6"), ("SR", "#eb6834")]):
            vals = [r[col] for r in rows if r[1] == proto]
            bars = ax.bar([i - 0.2 + 0.4 * j for i in x], vals, 0.38, color=color, label=proto)
            ax.bar_label(bars, fontsize=8, padding=2)
        ax.set_title(title)
        ax.set_xticks(list(x))
        ax.set_xticklabels([n.replace(": ", "\n") for n in names])
        ax.spines[["top", "right"]].set_visible(False)
        ax.grid(axis="y", color="#e5e5e5")
        ax.set_axisbelow(True)
        ax.margins(y=0.12)
    axes[0].legend(frameon=False)
    fig.suptitle("GBN vs SR  -  200 packets, N = 4, k = 3")
    fig.tight_layout()
    fig.savefig("thoery_2_output/gbn_vs_sr.png", dpi=160)
    print("\nsaved thoery_2_output/results.csv, gbn_vs_sr.png and logs/")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--protocol", choices=["gbn", "sr"], default="gbn")
    p.add_argument("--packets", type=int, default=20)
    p.add_argument("--window", type=int, default=4)
    p.add_argument("--bits", type=int, default=3)
    p.add_argument("--loss", type=float, default=0.10)
    p.add_argument("--corrupt", type=float, default=0.05)
    p.add_argument("--delay", type=float, default=0.10)
    p.add_argument("--timeout", type=float, default=30.0)
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--experiments", action="store_true")
    cfg = p.parse_args()

    if cfg.experiments:
        experiments(cfg)
    else:
        print_summary(cfg, run(cfg))


if __name__ == "__main__":
    main()
