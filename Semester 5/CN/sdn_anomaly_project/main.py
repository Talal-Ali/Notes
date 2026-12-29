import argparse
import os
import signal
import socket
import subprocess
import sys
import time
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

from mininet.cli import CLI
from mininet.log import info, setLogLevel

import config
from mawavia_detection import evaluation
from sarim_telemetry import overhead, stack
from talal_network.scenarios import TrafficRunner
from talal_network.topology import build_network, configure_network
from talal_network.validation import validate

ROOT = Path(__file__).resolve().parent
APPS = ["talal_network.forwarding", "sarim_telemetry.collector", "mawavia_detection.response"]


def start_controller(args, interval, out_dir):
    out_dir.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, PYTHONPATH=str(ROOT), POLL_INTERVAL=str(interval),
               MITIGATION_MODE=args.mode, RESULTS_DIR=str(out_dir.resolve()))
    log = open(out_dir / "controller.log", "w")
    proc = subprocess.Popen([args.controller, "--ofp-tcp-listen-port", str(config.CONTROLLER_PORT), *APPS],
                            cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    deadline = time.time() + 30
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"controller exited, see {out_dir / 'controller.log'}")
        try:
            socket.create_connection((config.CONTROLLER_IP, config.CONTROLLER_PORT), 1).close()
            info(f"*** controller up: poll {interval:g}s, mode {args.mode}\n")
            return proc
        except OSError:
            time.sleep(0.5)
    stop_controller(proc)
    raise RuntimeError("controller did not open its OpenFlow port")


def stop_controller(proc):
    try:
        os.killpg(proc.pid, signal.SIGTERM)
        proc.wait(timeout=10)
    except ProcessLookupError:
        pass
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()


@contextmanager
def network_session(args, loss, out_dir, labels):
    net = build_network(loss, args.datapath)
    net.start()
    runner = None
    try:
        configure_network(net)
        if not net.waitConnected(timeout=30):
            raise RuntimeError("switches did not connect to the controller")
        time.sleep(2)
        runner = TrafficRunner(net, out_dir, labels)
        runner.start_services()
        runner.start_background()
        _, ok, total, path_ok = validate(net, out_dir / "validation.txt")
        info(f"*** validation loss {loss:g}%: connectivity {ok}/{total}, routed path {'PASS' if path_ok else 'FAIL'}\n")
        yield net, runner
    finally:
        if runner:
            runner.stop()
        net.stop()


def experiment(args):
    root = Path(args.out) / datetime.now().strftime("%Y%m%d_%H%M%S")
    if args.grafana:
        stack.start()
    for interval in args.intervals:
        poll_dir = root / f"poll_{interval:g}s"
        controller = start_controller(args, interval, poll_dir)
        try:
            for loss in args.losses:
                labels = {"interval": interval, "loss": loss, "mode": args.mode}
                with network_session(args, loss, poll_dir / f"loss_{loss:g}", labels) as (_, runner):
                    warmup = args.warmup if args.warmup is not None else config.WARMUP_SECONDS + 3 * interval
                    info(f"*** baseline warmup {warmup:g}s\n")
                    time.sleep(warmup)
                    plan = [("normal", None, rep) for rep in range(1, args.normal_runs + 1)]
                    plan += [(kind, level, rep) for kind in args.attacks for level in args.levels
                             for rep in range(1, args.reps + 1)]
                    for i, (kind, level, rep) in enumerate(plan, 1):
                        info(f"*** [{interval:g}s | {loss:g}% | {i}/{len(plan)}] {kind} {level or ''} rep {rep}\n")
                        record = runner.run(kind, level, rep, args.pre, args.attack, args.cooldown,
                                            capture=args.capture and rep == 1)
                        info(f"    benign HTTP success {record['benign_http_success']}\n")
        finally:
            stop_controller(controller)
    report(root)


def report(results_dir):
    results_dir = Path(results_dir)
    overhead_rows = overhead.summarize(results_dir)
    attack_rows, normal_rows = evaluation.evaluate(results_dir)
    print(f"\nResults in {results_dir}")
    for r in overhead_rows:
        print(f"poll {r['interval_s']:g}s: {r['stats_msgs_per_sec_mean']:.2f} stats msgs/s, "
              f"CPU {r['cpu_percent_mean']:.1f}%")
    for r in normal_rows:
        print(f"normal poll {r['interval_s']:g}s loss {r['loss_pct']:g}%: FP rate {r['fp_rate_mean']:.4f} "
              f"({r['flagged']}/{r['observations']})")
    for r in attack_rows:
        delay = f"{r['delay_mean_s']:.2f}s" if r["delay_mean_s"] is not None else "-"
        mitigation = f"{r['mitigation_mean_s']:.2f}s" if r["mitigation_mean_s"] is not None else "-"
        print(f"{r['kind']:>9} {r['level']:>6} poll {r['interval_s']:g}s loss {r['loss_pct']:g}%: "
              f"detected {r['detection_rate']:.0%}, delay {delay}, mitigation {mitigation}")


def interactive(args, open_cli):
    out = Path(args.out) / f"{'demo' if open_cli else 'validate'}_{datetime.now():%Y%m%d_%H%M%S}"
    controller = start_controller(args, args.interval, out)
    try:
        labels = {"interval": args.interval, "loss": args.loss, "mode": args.mode}
        with network_session(args, args.loss, out, labels) as (net, _):
            print(f"validation report: {out / 'validation.txt'}")
            if open_cli:
                print(f"metrics: http://localhost:{config.PROMETHEUS_PORT}/metrics  grafana: http://localhost:3000")
                print(f"try: att hping3 -q -S -s 40000 -k -p 80 -i u2000 {config.ATTACK_TARGET}")
                CLI(net)
    finally:
        stop_controller(controller)


def parse_args():
    parser = argparse.ArgumentParser(description="SDN telemetry and traffic anomaly detection")
    parser.add_argument("--mode", choices=("drop", "meter"), default="drop")
    parser.add_argument("--datapath", choices=("kernel", "user"), default="kernel")
    parser.add_argument("--controller", default="osken-manager")
    parser.add_argument("--out", default=str(ROOT / "results"))
    parser.add_argument("--grafana", action="store_true")
    sub = parser.add_subparsers(dest="command", required=True)

    exp = sub.add_parser("experiment")
    exp.add_argument("--intervals", type=float, nargs="+", default=list(config.POLL_INTERVALS))
    exp.add_argument("--losses", type=float, nargs="+", default=list(config.LOSS_LEVELS))
    exp.add_argument("--reps", type=int, default=config.REPETITIONS)
    exp.add_argument("--normal-runs", type=int, default=config.NORMAL_RUNS)
    exp.add_argument("--attacks", nargs="+", default=list(config.ATTACK_RATES), choices=list(config.ATTACK_RATES))
    exp.add_argument("--levels", nargs="+", default=["low", "medium", "high"], choices=["low", "medium", "high"])
    exp.add_argument("--pre", type=float, default=config.PRE_ATTACK_SECONDS)
    exp.add_argument("--attack", type=float, default=config.ATTACK_SECONDS)
    exp.add_argument("--cooldown", type=float, default=config.COOLDOWN_SECONDS)
    exp.add_argument("--warmup", type=float, default=None)
    exp.add_argument("--no-capture", dest="capture", action="store_false")

    for name in ("demo", "validate"):
        p = sub.add_parser(name)
        p.add_argument("--interval", type=float, default=2.0)
        p.add_argument("--loss", type=float, default=0.0)

    rep = sub.add_parser("report")
    rep.add_argument("results_dir")
    return parser.parse_args()


def main():
    args = parse_args()
    if args.command == "report":
        report(args.results_dir)
        return
    if os.geteuid() != 0:
        sys.exit("run as root: sudo python3 main.py ...")
    setLogLevel("info")
    if args.command == "experiment":
        experiment(args)
    else:
        if args.grafana:
            stack.start()
        interactive(args, args.command == "demo")


if __name__ == "__main__":
    main()
