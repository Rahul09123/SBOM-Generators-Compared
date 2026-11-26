"""Create IEEE-sized figures from the archived, nine-image pilot result CSVs."""
from pathlib import Path
import csv
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parent.parent
REPORT = Path(__file__).resolve().parent / "accuracy_by_image.csv"
RAW_COUNTS = Path(__file__).resolve().parent / "raw_component_counts.csv"
OUT = Path(__file__).resolve().parent / "figures"
OUT.mkdir(exist_ok=True)
order = ["alpine-baseline", "debian-baseline", "python-baseline", "python-controlled",
         "node-baseline", "node-controlled", "java-baseline", "java-controlled", "juice-shop"]
labels = ["Alpine", "Debian", "Py base", "Py fixture", "Node base", "Node fixture",
          "Java base", "Java fixture", "Juice Shop"]
with REPORT.open(newline="", encoding="utf-8") as f:
    rows = [r for r in csv.DictReader(f) if r["image_id"] in set(order)]
tools = ["syft", "trivy", "cdxgen"]
tool_labels = ["Syft", "Trivy", "cdxgen"]
plt.rcParams.update({"font.family": "serif", "font.size": 8, "axes.labelsize": 8,
                     "xtick.labelsize": 7, "ytick.labelsize": 7,
                     "legend.fontsize": 7, "figure.dpi": 300,
                     "savefig.dpi": 600, "axes.linewidth": .65})

# Figure 1: strict identity F1 across base and controlled images.
fig, ax = plt.subplots(figsize=(7.0, 2.55))
x = np.arange(len(order)); width = .23
hatches = ["///", "\\\\\\", "..."]
for j, (tool, label) in enumerate(zip(tools, tool_labels)):
    vals = [float(next(r["f1"] for r in rows if r["image_id"] == image and r["tool"] == tool)) for image in order]
    bars = ax.bar(x + (j-1)*width, vals, width, label=label,
                  color=["white", "#c8c8c8", "#777777"][j], edgecolor="black",
                  linewidth=.55, hatch=hatches[j])
ax.set_xticks(x, labels)
ax.tick_params(axis="x", labelrotation=18)
ax.set_ylim(.65, 1.08)
ax.set_ylabel("Strict identity F1")
ax.set_yticks([.7, .8, .9, 1.0])
ax.grid(axis="y", linewidth=.35, color="#bbbbbb", zorder=0)
ax.set_axisbelow(True)
ax.legend(ncol=3, frameon=False, loc="lower left", bbox_to_anchor=(0, 1.01), borderaxespad=0)
for spine in ("top", "right"): ax.spines[spine].set_visible(False)
fig.tight_layout(pad=.7)
fig.savefig(OUT / "strict_f1.pdf", bbox_inches="tight")
fig.savefig(OUT / "strict_f1.png", bbox_inches="tight")
plt.close(fig)

# Figure 2: aggregate discrepancy classification from all nine fresh images.
agg = {tool: {"Source aliases": 0, "Other unmatched": 0, "Missing reference": 0} for tool in tools}
for row in rows:
    agg[row["tool"]]["Source aliases"] += int(row["source_aliases"])
    agg[row["tool"]]["Other unmatched"] += int(row["other_unmatched"])
    agg[row["tool"]]["Missing reference"] += int(row["fn"])
fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.0, 2.3), gridspec_kw={"width_ratios":[1.4,1]})
x_tools = np.arange(len(tools))
alias_vals = np.array([agg[t]["Source aliases"] for t in tools])
bars = ax1.bar(x_tools, alias_vals, .55, color="#999999", edgecolor="black", hatch="///", linewidth=.55)
for rect, value in zip(bars, alias_vals):
    ax1.text(rect.get_x()+rect.get_width()/2, value+5, str(value), ha="center", va="bottom", fontsize=7)
ax1.set_xticks(x_tools, tool_labels)
ax1.set_ylabel("Verified source-name aliases")
ax1.set_ylim(0, max(10, alias_vals.max()*1.18))
ax1.grid(axis="y", linewidth=.35, color="#bbbbbb", zorder=0); ax1.set_axisbelow(True)
for spine in ("top", "right"): ax1.spines[spine].set_visible(False)

width = .32
for j, (name, color, hatch) in enumerate([
    ("Other unmatched", "#c8c8c8", "xx"),
    ("Missing reference", "white", "++"),
]):
    vals = np.array([agg[t][name] for t in tools])
    bars = ax2.bar(x_tools + (j-.5)*width, vals, width, color=color, edgecolor="black",
                   linewidth=.55, hatch=hatch, label=name)
    for rect, value in zip(bars, vals):
        if value:
            ax2.text(rect.get_x()+rect.get_width()/2, value+.12, str(value), ha="center", va="bottom", fontsize=7)
ax2.set_xticks(x_tools, tool_labels)
ax2.set_ylabel("Other extras / missing")
ax2.set_ylim(0, 7)
ax2.set_yticks(range(0,7))
ax2.grid(axis="y", linewidth=.35, color="#bbbbbb", zorder=0); ax2.set_axisbelow(True)
ax2.legend(frameon=False, fontsize=6, loc="upper left")
for spine in ("top", "right"): ax2.spines[spine].set_visible(False)
fig.tight_layout(pad=.7)
fig.savefig(OUT / "mismatch_classes.pdf", bbox_inches="tight")
fig.savefig(OUT / "mismatch_classes.png", bbox_inches="tight")
plt.close(fig)

# Figure 3: raw CycloneDX component records from each first-pass scan.
counts = {image: {} for image in order}
with RAW_COUNTS.open(newline="", encoding="utf-8") as f:
    for row in csv.DictReader(f):
        if row["image_id"] in counts:
            counts[row["image_id"]][row["tool"]] = int(row["component_records"])
fig, ax = plt.subplots(figsize=(7.0, 2.65))
x = np.arange(len(order)); width = .23
for j, (tool, label) in enumerate(zip(tools, tool_labels)):
    vals = [counts[image][tool] for image in order]
    ax.bar(x + (j-1)*width, vals, width, label=label,
           color=["white", "#c8c8c8", "#777777"][j], edgecolor="black",
           linewidth=.55, hatch=hatches[j])
ax.set_xticks(x, labels)
ax.tick_params(axis="x", labelrotation=18)
ax.set_yscale("log")
ax.set_ylabel("CycloneDX component records (log scale)")
ax.grid(axis="y", which="both", linewidth=.35, color="#bbbbbb", zorder=0)
ax.set_axisbelow(True)
ax.legend(ncol=3, frameon=False, loc="lower left", bbox_to_anchor=(0, 1.01), borderaxespad=0)
for spine in ("top", "right"): ax.spines[spine].set_visible(False)
fig.tight_layout(pad=.7)
fig.savefig(OUT / "sbom_record_counts.pdf", bbox_inches="tight")
fig.savefig(OUT / "sbom_record_counts.png", bbox_inches="tight")
plt.close(fig)

# Figure 4: pooled strict precision, recall, and F1, computed from micro counts.
pooled = {tool: {key: 0 for key in ("tp", "fp", "fn")} for tool in tools}
for row in rows:
    t = row["tool"]
    pooled[t]["tp"] += int(row["tp"])
    pooled[t]["fp"] += int(row["source_aliases"]) + int(row["other_unmatched"])
    pooled[t]["fn"] += int(row["fn"])
metrics = {}
for tool in tools:
    tp, fp, fn = pooled[tool]["tp"], pooled[tool]["fp"], pooled[tool]["fn"]
    p = tp / (tp + fp) if tp + fp else 1.0
    r = tp / (tp + fn) if tp + fn else 1.0
    metrics[tool] = (p, r, 2 * p * r / (p + r) if p + r else 0.0)
fig, ax = plt.subplots(figsize=(4.0, 2.5))
x = np.arange(len(tools)); width = .23
for j, name in enumerate(("Precision", "Recall", "F1")):
    vals = [metrics[t][j] for t in tools]
    ax.bar(x + (j-1)*width, vals, width, label=name,
           color=["white", "#c8c8c8", "#777777"][j], edgecolor="black",
           linewidth=.55, hatch=hatches[j])
ax.set_xticks(x, tool_labels)
ax.set_ylim(.80, 1.025)
ax.set_yticks([.80, .85, .90, .95, 1.00])
ax.set_ylabel("Pooled strict score")
ax.grid(axis="y", linewidth=.35, color="#bbbbbb", zorder=0)
ax.set_axisbelow(True)
ax.legend(ncol=3, frameon=False, loc="lower left", bbox_to_anchor=(0, 1.01), borderaxespad=0)
for spine in ("top", "right"): ax.spines[spine].set_visible(False)
fig.tight_layout(pad=.7)
fig.savefig(OUT / "pooled_metrics.pdf", bbox_inches="tight")
fig.savefig(OUT / "pooled_metrics.png", bbox_inches="tight")
plt.close(fig)
print(f"Figures written to {OUT}")
