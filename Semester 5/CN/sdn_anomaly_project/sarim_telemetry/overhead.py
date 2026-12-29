from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

from common import grouped_bars, mean_std, read_jsonl, write_csv


def summarize(results_dir):
    results_dir = Path(results_dir)
    rows = []
    for poll_dir in sorted(results_dir.glob("poll_*s"), key=lambda p: float(p.name[5:-1])):
        records = [r for r in read_jsonl(poll_dir / "polling.jsonl") if r["switches"] > 0][1:]
        if not records:
            continue
        msgs = mean_std([r["stats_msgs_per_sec"] for r in records])
        cpu = mean_std([r["cpu_percent"] for r in records])
        rtt = mean_std([r["rtt_ms"] for r in records])
        packet_in = mean_std([r["packet_in_per_sec"] for r in records])
        flows = mean_std([r["flow_entries"] for r in records])
        rows.append({"interval_s": records[0]["interval"], "samples": len(records),
                     "stats_msgs_per_sec_mean": msgs[0], "stats_msgs_per_sec_std": msgs[1],
                     "cpu_percent_mean": cpu[0], "cpu_percent_std": cpu[1],
                     "stats_rtt_ms_mean": rtt[0], "stats_rtt_ms_std": rtt[1],
                     "packet_in_per_sec_mean": packet_in[0], "flow_entries_mean": flows[0]})
    write_csv(results_dir / "overhead_summary.csv", rows)
    if rows:
        by_interval = {r["interval_s"]: r for r in rows}
        intervals = list(by_interval)
        fig, axes = plt.subplots(1, 3, figsize=(13, 4))
        for ax, (key, label) in zip(axes, (("stats_msgs_per_sec", "OpenFlow stats msgs/s"),
                                           ("cpu_percent", "Controller CPU %"),
                                           ("stats_rtt_ms", "Stats RTT (ms)"))):
            grouped_bars(ax, intervals, ["measured"],
                         lambda g, _: (by_interval[g][f"{key}_mean"], by_interval[g][f"{key}_std"]),
                         label, f"{label} vs polling interval (s)")
        fig.tight_layout()
        fig.savefig(results_dir / "overhead.png", dpi=150)
        plt.close(fig)
    return rows
