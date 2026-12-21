"""Render architecture + workflow diagrams to PNG (matplotlib only).  python documentation/diagrams/generate_diagrams.py"""
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

OUT = Path(__file__).parent
BG, PANEL, EDGE, TXT, RED = "#0a1020", "#121b30", "#2a3550", "#e7ebf4", "#e5484d"


def box(ax, x, y, w, h, title, sub="", accent=False):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.15", fc=PANEL, ec=RED if accent else EDGE, lw=1.6))
    ax.text(x + w / 2, y + h * (0.62 if sub else 0.5), title, ha="center", va="center", color=TXT, fontsize=10, fontweight="bold")
    if sub:
        ax.text(x + w / 2, y + h * 0.28, sub, ha="center", va="center", color="#9aa6bd", fontsize=7.5)


def arrow(ax, a, b, label=""):
    ax.annotate("", xy=b, xytext=a, arrowprops=dict(arrowstyle="-|>", color="#9aa6bd", lw=1.3))
    if label:
        ax.text((a[0] + b[0]) / 2, (a[1] + b[1]) / 2 + 0.12, label, color="#9aa6bd", fontsize=7, ha="center")


def canvas(w, h, title):
    fig, ax = plt.subplots(figsize=(w, h)); fig.patch.set_facecolor(BG); ax.set_facecolor(BG); ax.axis("off")
    ax.set_xlim(0, 16); ax.set_ylim(0, 9); ax.text(8, 8.6, title, ha="center", color=TXT, fontsize=14, fontweight="bold")
    return fig, ax


fig, ax = canvas(14, 7.9, "Architecture - Explainable Phishing Detection Platform")
box(ax, 0.4, 6.2, 3.4, 1.4, "Web UI", "HTML/CSS/JS + Plotly\nscan · dashboard · investigations")
box(ax, 0.4, 4.2, 3.4, 1.4, "Chrome extension (MV3)", "URL checks · explicit page analysis")
box(ax, 5.2, 4.6, 5.0, 3.0, "FastAPI backend", "auth/RBAC · validation · rate limits\nscan · predict · threat · risk\ninvestigations · feedback · analytics", True)
box(ax, 11.8, 6.4, 3.8, 1.2, "ML engine", "RF / XGBoost pipelines · SHAP")
box(ax, 11.8, 4.7, 3.8, 1.2, "Threat intelligence", "PhishTank · URLhaus · feed snapshots")
box(ax, 11.8, 3.0, 3.8, 1.2, "Risk engine", "evidence fusion · rubric · rules")
box(ax, 5.2, 1.4, 5.0, 1.5, "PostgreSQL", "scans · predictions · explanations · TI results\nrisk · investigations · notes · feedback · users")
box(ax, 11.8, 1.2, 3.8, 1.2, "Trained models + reports", "joblib artifacts · evaluation JSON\n(loaded by the ML engine)")
arrow(ax, (3.8, 6.9), (5.2, 6.6), "HTTPS/JSON"); arrow(ax, (3.8, 4.9), (5.2, 5.3), "Bearer JWT")
arrow(ax, (10.2, 6.9), (11.8, 6.9)); arrow(ax, (10.2, 6.0), (11.8, 5.3)); arrow(ax, (10.2, 5.2), (11.8, 3.8))
arrow(ax, (7.7, 4.6), (7.7, 2.9), "SQLAlchemy")
fig.savefig(OUT / "architecture.png", dpi=150, facecolor=BG, bbox_inches="tight"); plt.close(fig)

fig, ax = canvas(15, 7, "Scan workflow")
steps = [("1 Validate", "http(s) only\nno private hosts"), ("2 Features", "URL string (+ page\nindicators if supplied)"), ("3 ML + SHAP", "probability, class,\ntop contributions"),
         ("4 Threat intel", "PhishTank + URLhaus\nmatch / no match / unavailable"), ("5 Risk fusion", "points rubric + rules\nLow..Critical"), ("6 Persist & show", "DB record, dashboard,\ninvestigation, feedback")]
for i, (t, s) in enumerate(steps):
    x = 0.3 + i * 2.6
    box(ax, x, 4.0, 2.3, 1.7, t, s, i == 4)
    if i:
        arrow(ax, (x - 0.3, 4.85), (x, 4.85))
ax.text(8, 2.6, "Steps 3 and 4 run concurrently. A failed provider never blocks the scan; it is recorded as 'unavailable'.\n"
        "Analyst feedback is stored, reviewed by an admin, exported to CSV - models are never retrained automatically.", ha="center", color="#9aa6bd", fontsize=9)
fig.savefig(OUT / "scan_workflow.png", dpi=150, facecolor=BG, bbox_inches="tight"); plt.close(fig)
print("wrote", sorted(p.name for p in OUT.glob("*.png")))
