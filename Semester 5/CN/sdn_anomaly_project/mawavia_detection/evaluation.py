from collections import defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

from common import grouped_bars, mean_std, read_jsonl, write_csv


def load(poll_dir):
    events = read_jsonl(poll_dir / "alerts.jsonl")
    alerts = sorted((e for e in events if e["event"] == "alert"), key=lambda e: e["ts"])
    follow = defaultdict(dict)
    for e in events:
        if e["event"] != "alert":
            follow[e["alert_id"]].setdefault(e["event"], e)
    scenarios = [s for f in sorted(poll_dir.glob("loss_*/scenarios.jsonl")) for s in read_jsonl(f)]
    return alerts, follow, read_jsonl(poll_dir / "observations.jsonl"), scenarios


def attack_row(s, alerts, follow):
    grace = 2 * s["interval"]
    hit = next((a for a in alerts if a["src"] == s["attacker_ip"]
                and s["window_start"] <= a["ts"] <= s["window_end"] + grace), None)
    row = {"interval_s": s["interval"], "loss_pct": s["loss"], "kind": s["kind"], "level": s["level"],
           "rate_pps": s["rate_pps"], "rep": s["rep"], "detected": hit is not None,
           "detected_kind": hit["kind"] if hit else None, "kind_correct": bool(hit and hit["kind"] == s["kind"]),
           "detection_delay_s": None, "install_latency_s": None, "mitigation_time_s": None,
           "benign_http_success": s["benign_http_success"]}
    if hit:
        row["detection_delay_s"] = max(0.0, hit["ts"] - s["window_start"])
        installed = follow[hit["alert_id"]].get("installed")
        effective = follow[hit["alert_id"]].get("effective")
        row["install_latency_s"] = installed["install_latency"] if installed else None
        row["mitigation_time_s"] = effective["mitigation_time"] if effective else None
    return row


def normal_row(s, alerts, observations):
    window = [o for o in observations if o["ready"] and s["t_start"] <= o["ts"] <= s["t_end"]]
    flagged = sum(1 for o in window if o["flagged"])
    return {"interval_s": s["interval"], "loss_pct": s["loss"], "rep": s["rep"], "observations": len(window),
            "flagged": flagged, "fp_rate": flagged / len(window) if window else None,
            "alerts": sum(1 for a in alerts if s["t_start"] <= a["ts"] <= s["t_end"]),
            "benign_http_success": s["benign_http_success"]}


def summarize_attacks(runs):
    groups = defaultdict(list)
    for r in runs:
        groups[(r["interval_s"], r["loss_pct"], r["kind"], r["level"])].append(r)
    rows = []
    order = {"low": 0, "medium": 1, "high": 2}
    for (interval, loss, kind, level), items in sorted(groups.items(),
                                                       key=lambda kv: (*kv[0][:3], order.get(kv[0][3], 3))):
        delay = mean_std([r["detection_delay_s"] for r in items])
        mitigation = mean_std([r["mitigation_time_s"] for r in items])
        install = mean_std([r["install_latency_s"] for r in items])
        benign = mean_std([r["benign_http_success"] for r in items])
        rows.append({"interval_s": interval, "loss_pct": loss, "kind": kind, "level": level, "runs": len(items),
                     "detection_rate": sum(r["detected"] for r in items) / len(items),
                     "kind_accuracy": sum(r["kind_correct"] for r in items) / len(items),
                     "delay_mean_s": delay[0], "delay_std_s": delay[1],
                     "mitigation_mean_s": mitigation[0], "mitigation_std_s": mitigation[1],
                     "install_latency_mean_s": install[0], "benign_http_success_mean": benign[0]})
    return rows


def summarize_normal(normals):
    groups = defaultdict(list)
    for r in normals:
        groups[(r["interval_s"], r["loss_pct"])].append(r)
    rows = []
    for (interval, loss), items in sorted(groups.items()):
        rate = mean_std([r["fp_rate"] for r in items])
        rows.append({"interval_s": interval, "loss_pct": loss, "runs": len(items),
                     "observations": sum(r["observations"] for r in items),
                     "flagged": sum(r["flagged"] for r in items), "fp_rate_mean": rate[0], "fp_rate_std": rate[1],
                     "alerts": sum(r["alerts"] for r in items)})
    return rows


def plot(results_dir, runs, normals):
    kinds = sorted({r["kind"] for r in runs})
    intervals = sorted({r["interval_s"] for r in runs} | {r["interval_s"] for r in normals})
    levels = [lv for lv in ("low", "medium", "high") if any(r["level"] == lv for r in runs)]
    for key, label, name in (("detection_delay_s", "Detection delay (s)", "detection_delay.png"),
                             ("mitigation_time_s", "Alert to verified mitigation (s)", "mitigation_time.png")):
        if not kinds:
            break
        fig, axes = plt.subplots(1, len(kinds), figsize=(5 * len(kinds), 4), squeeze=False)
        for ax, kind in zip(axes[0], kinds):
            grouped_bars(ax, intervals, levels,
                         lambda g, lv: mean_std([r[key] for r in runs
                                                 if r["kind"] == kind and r["interval_s"] == g and r["level"] == lv]),
                         label, f"{kind} by polling interval (s)")
        fig.tight_layout()
        fig.savefig(results_dir / name, dpi=150)
        plt.close(fig)
    if normals:
        losses = sorted({r["loss_pct"] for r in normals})
        fig, ax = plt.subplots(figsize=(6, 4))
        grouped_bars(ax, intervals, losses,
                     lambda g, loss: mean_std([r["fp_rate"] for r in normals
                                               if r["interval_s"] == g and r["loss_pct"] == loss]),
                     "False-positive rate", "Normal runs by polling interval (s), series = loss %")
        fig.tight_layout()
        fig.savefig(results_dir / "false_positive_rate.png", dpi=150)
        plt.close(fig)


def evaluate(results_dir):
    results_dir = Path(results_dir)
    runs, normals = [], []
    for poll_dir in sorted(results_dir.glob("poll_*s")):
        alerts, follow, observations, scenarios = load(poll_dir)
        for s in scenarios:
            if s["kind"] == "normal":
                normals.append(normal_row(s, alerts, observations))
            else:
                runs.append(attack_row(s, alerts, follow))
    attack_summary = summarize_attacks(runs)
    normal_summary = summarize_normal(normals)
    write_csv(results_dir / "detection_runs.csv", runs)
    write_csv(results_dir / "detection_summary.csv", attack_summary)
    write_csv(results_dir / "false_positive_runs.csv", normals)
    write_csv(results_dir / "false_positive_summary.csv", normal_summary)
    plot(results_dir, runs, normals)
    return attack_summary, normal_summary
