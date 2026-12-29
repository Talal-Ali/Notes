import csv
import json
import statistics
from pathlib import Path


def read_jsonl(path):
    path = Path(path)
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def mean_std(values):
    values = [v for v in values if v is not None]
    if not values:
        return None, None
    return statistics.fmean(values), statistics.stdev(values) if len(values) > 1 else 0.0


def write_csv(path, rows):
    if not rows:
        return
    with open(path, "w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def grouped_bars(ax, groups, series, lookup, ylabel, title):
    width = 0.8 / max(1, len(series))
    for i, name in enumerate(series):
        stats = [lookup(group, name) for group in groups]
        means = [s[0] if s[0] is not None else float("nan") for s in stats]
        stds = [s[1] if s[1] is not None else 0 for s in stats]
        ax.bar([g + (i - (len(series) - 1) / 2) * width for g in range(len(groups))], means, width,
               yerr=stds, capsize=3, label=str(name))
    ax.set_xticks(range(len(groups)))
    ax.set_xticklabels([f"{g:g}" if isinstance(g, (int, float)) else str(g) for g in groups])
    ax.set_ylabel(ylabel)
    ax.set_title(title)
    ax.legend(fontsize=8)
