"""Visual system for the dashboard: CSS, a Plotly template and small HTML components.

Colors follow a validated dark-mode palette (CVD-safe, >=3:1 on the surface).
Data colors never carry meaning alone: every chart also has labels or a table.
"""

from __future__ import annotations

import html

import plotly.graph_objects as go
import plotly.io as pio

# ------------------------------------------------------------------ tokens
BG = "#0b1020"
SURFACE = "#131a2a"
SURFACE_2 = "#182136"
BORDER = "#232c40"
TEXT = "#e6e9ef"
TEXT_2 = "#9aa3b5"
GRID = "#263049"
ACCENT = "#338ced"          # categorical slot 1 (dark)
SERIES = ["#338ced", "#e76624", "#00a888", "#d28e05", "#e24d8b", "#0aac23", "#9887ef", "#eb6263"]
SEQUENTIAL = ["#16223a", "#0f4a96", "#1b64be", "#338ced", "#6aabf1", "#b6d5f8"]  # near-surface -> bright
STATUS = {"good": "#0aac23", "warning": "#fbb315", "serious": "#f18a59", "critical": "#dc3c3d"}
SEVERITY = {"critical": STATUS["critical"], "high": STATUS["serious"], "medium": STATUS["warning"], "low": "#9aa3b5"}
SEVERITY_ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "⚪"}
LAYER = {"bronze": "#c98a4b", "silver": "#b8c2d3", "gold": "#e3b341"}  # branding, not data

FONT = "Inter, 'Segoe UI', system-ui, -apple-system, sans-serif"
MONO = "'JetBrains Mono', 'SFMono-Regular', Menlo, Consolas, monospace"

# ------------------------------------------------------------------ plotly template
pio.templates["soc"] = go.layout.Template(
    layout=dict(
        font=dict(family=FONT, color=TEXT, size=13),
        paper_bgcolor=SURFACE,
        plot_bgcolor=SURFACE,
        colorway=SERIES,
        margin=dict(l=16, r=56, t=20, b=40),
        xaxis=dict(gridcolor=GRID, zeroline=False, linecolor=BORDER, tickfont=dict(color=TEXT_2)),
        # Non-breaking spaces keep long category labels off the card's left edge
        # (automargin sizes the margin to the label, spaces included).
        yaxis=dict(gridcolor=GRID, zeroline=False, linecolor=BORDER, tickfont=dict(color=TEXT_2),
                   tickprefix="\u00a0\u00a0\u00a0"),
        hoverlabel=dict(bgcolor=SURFACE_2, bordercolor=BORDER, font=dict(family=FONT, color=TEXT)),
        legend=dict(font=dict(color=TEXT_2), bgcolor="rgba(0,0,0,0)"),
        bargap=0.35,
    )
)
pio.templates.default = "soc"

# ------------------------------------------------------------------ CSS
CSS = f"""
<style>
/* System fonts only: the dashboard makes no third-party requests. */
html, body, [class*="css"], .stApp {{ font-family: {FONT}; }}
.stApp {{
  background:
    radial-gradient(1200px 600px at 10% -10%, rgba(51,140,237,0.12), transparent 60%),
    radial-gradient(900px 500px at 110% 10%, rgba(152,135,239,0.08), transparent 60%),
    {BG};
}}
.block-container {{ padding-top: 1.6rem; padding-bottom: 3rem; max-width: 1400px; }}
header[data-testid="stHeader"] {{ background: transparent; }}
section[data-testid="stSidebar"] {{ background: {SURFACE}; border-right: 1px solid {BORDER}; }}

/* hero */
.hero {{ display:flex; align-items:center; gap:18px; margin-bottom: 6px; }}
.hero-logo {{ width:52px; height:52px; border-radius:14px; display:grid; place-items:center;
  background: linear-gradient(135deg, #1b64be, #6a4ce2); box-shadow: 0 8px 30px rgba(51,140,237,.35); }}
.hero h1 {{ font-size: 1.85rem; font-weight: 700; margin: 0; letter-spacing: -0.02em; color:{TEXT}; }}
.hero p {{ margin: 2px 0 0; color: {TEXT_2}; font-size: 0.98rem; }}
.pill {{ display:inline-flex; align-items:center; gap:6px; padding: 3px 10px; border-radius: 999px;
  font-size: .75rem; font-weight: 600; letter-spacing:.02em; border:1px solid {BORDER}; color:{TEXT_2};
  background:{SURFACE_2}; margin-right:6px; }}
.pill .dot {{ width:7px; height:7px; border-radius:50%; background:{STATUS['good']};
  box-shadow: 0 0 0 3px rgba(10,172,35,.18); }}

/* section titles */
.section {{ margin: 28px 0 10px; display:flex; align-items:baseline; gap:10px; }}
.section h3 {{ font-size: 1.05rem; font-weight: 650; margin:0; color:{TEXT}; }}
.section span {{ color:{TEXT_2}; font-size:.85rem; }}

/* cards */
.card {{ background:{SURFACE}; border:1px solid {BORDER}; border-radius:14px; padding:16px 18px; min-height:142px; }}
.kpi-label {{ color:{TEXT_2}; font-size:.78rem; text-transform:uppercase; letter-spacing:.08em; font-weight:600; }}
.kpi-value {{ font-size: 2rem; font-weight: 700; letter-spacing:-0.02em; margin-top: 4px; color:{TEXT}; }}
.kpi-sub {{ color:{TEXT_2}; font-size:.82rem; margin-top: 2px; }}
.kpi-accent {{ height:3px; border-radius:3px; margin-bottom:12px; width:36px; }}

/* medallion pipeline */
.pipeline {{ display:grid; grid-template-columns: 1fr auto 1fr auto 1fr auto 1fr; align-items:stretch; gap:10px; }}
.stage {{ background:{SURFACE}; border:1px solid {BORDER}; border-radius:14px; padding:14px 16px; position:relative; overflow:hidden; }}
.stage::before {{ content:""; position:absolute; inset:0 auto 0 0; width:4px; background: var(--c); }}
.stage .name {{ font-weight:650; font-size:.95rem; display:flex; align-items:center; gap:8px; color:{TEXT}; }}
.stage .desc {{ color:{TEXT_2}; font-size:.8rem; margin-top:4px; line-height:1.35; }}
.stage .meta {{ margin-top:10px; font-family:{MONO}; font-size:.78rem; color:{TEXT}; }}
.stage.pending {{ opacity:.6; border-style:dashed; }}
.arrow {{ display:grid; place-items:center; color:{TEXT_2}; font-size:1.2rem; }}
.badge {{ font-size:.68rem; font-weight:700; padding:2px 8px; border-radius:999px; letter-spacing:.04em; }}
.badge.live {{ background:rgba(10,172,35,.15); color:#4fd162; border:1px solid rgba(10,172,35,.4); }}
.badge.next {{ background:rgba(154,163,181,.1); color:{TEXT_2}; border:1px solid {BORDER}; }}

/* event tiles */
.evt {{ background:{SURFACE}; border:1px solid {BORDER}; border-radius:12px; padding:12px 14px; min-height:188px; }}
.evt .id {{ font-family:{MONO}; font-size:.78rem; color:{ACCENT}; background:rgba(51,140,237,.12);
  padding:2px 8px; border-radius:6px; display:inline-block; }}
.evt .src {{ float:right; font-size:.7rem; color:{TEXT_2}; text-transform:uppercase; letter-spacing:.06em; margin-top:3px; }}
.evt .n {{ font-size:1.5rem; font-weight:700; margin-top:8px; color:{TEXT}; }}
.evt .t {{ font-weight:600; font-size:.88rem; color:{TEXT}; }}
.evt .w {{ color:{TEXT_2}; font-size:.78rem; margin-top:2px; }}

/* dataset catalog */
.ds {{ background:{SURFACE}; border:1px solid {BORDER}; border-radius:14px; padding:16px; min-height:335px; display:flex; flex-direction:column; transition: border-color .15s; }}
.ds:hover {{ border-color:#3a4766; }}
.ds .tech {{ font-family:{MONO}; font-size:.75rem; color:{TEXT}; background:{SURFACE_2}; border:1px solid {BORDER};
  padding:2px 8px; border-radius:6px; align-self:flex-start; }}
.ds h4 {{ margin:10px 0 4px; font-size:1rem; font-weight:650; color:{TEXT}; }}
.ds .tactics {{ color:{TEXT_2}; font-size:.78rem; }}
.ds p {{ color:{TEXT_2}; font-size:.82rem; line-height:1.45; margin:8px 0 10px; flex:1; }}
.ds .foot {{ display:flex; justify-content:space-between; font-size:.78rem; color:{TEXT_2}; border-top:1px solid {BORDER}; padding-top:8px; }}
.ds .foot b {{ color:{TEXT}; font-family:{MONO}; font-weight:500; }}

/* findings */
.finding {{ display:flex; gap:12px; align-items:flex-start; background:{SURFACE}; border:1px solid {BORDER};
  border-radius:12px; padding:12px 14px; margin-bottom:8px; }}
.finding .ic {{ flex:none; width:26px; height:26px; border-radius:8px; display:grid; place-items:center; font-size:.85rem; font-weight:700; }}
.finding .ic.warning {{ background:rgba(251,179,21,.14); color:{STATUS['warning']}; }}
.finding .ic.good {{ background:rgba(10,172,35,.14); color:#4fd162; }}
.finding b {{ color:{TEXT}; font-weight:600; }}
.finding div {{ color:{TEXT_2}; font-size:.86rem; line-height:1.45; }}
.finding code {{ font-family:{MONO}; font-size:.78rem; color:{TEXT}; background:{SURFACE_2}; padding:1px 5px; border-radius:4px; }}

/* detection alerts */
.alert {{ background:{SURFACE}; border:1px solid {BORDER}; border-left:4px solid var(--sev); border-radius:12px;
  padding:14px 16px; margin-bottom:10px; }}
.alert .hd {{ display:flex; align-items:center; gap:10px; flex-wrap:wrap; }}
.alert .sev {{ font-size:.7rem; font-weight:700; letter-spacing:.05em; padding:2px 8px; border-radius:999px;
  color:var(--sev); border:1px solid var(--sev); text-transform:uppercase; }}
.alert .ttl {{ font-weight:650; color:{TEXT}; }}
.alert .when {{ color:{TEXT_2}; font-size:.8rem; margin-left:auto; font-family:{MONO}; }}
.alert .body {{ color:{TEXT_2}; font-size:.86rem; margin-top:6px; line-height:1.5; }}
.alert .body b {{ color:{TEXT}; }}
/* suspicious-command list: every command line shown in full, wrapped */
.cmds {{ border:1px solid {BORDER}; border-radius:12px; overflow:hidden; background:{SURFACE}; margin-bottom:14px; }}
.cmd {{ padding:10px 14px; border-top:1px solid {BORDER}; border-left:3px solid var(--sev); }}
.cmd:first-child {{ border-top:none; }}
.cmd .m {{ display:flex; flex-wrap:wrap; gap:6px 14px; align-items:center; font-size:.8rem; color:{TEXT_2}; }}
.cmd .m b {{ color:{TEXT}; font-weight:600; }}
.cmd .sv {{ font-size:.68rem; font-weight:700; letter-spacing:.05em; text-transform:uppercase; color:var(--sev);
  border:1px solid var(--sev); border-radius:999px; padding:1px 8px; }}
.cmd .r {{ margin-left:auto; font-family:{MONO}; font-size:.74rem; color:{TEXT}; background:{SURFACE_2};
  border:1px solid {BORDER}; border-radius:6px; padding:1px 7px; }}
.cmd code {{ display:block; margin-top:6px; font-family:{MONO}; font-size:.78rem; color:{TEXT}; background:{BG};
  border-radius:8px; padding:7px 10px; white-space:pre-wrap; word-break:break-all; line-height:1.45; }}
.cmd code .more {{ color:{TEXT_2}; font-style:italic; }}
.chip {{ display:inline-block; font-family:{MONO}; font-size:.74rem; color:{TEXT}; background:{SURFACE_2};
  border:1px solid {BORDER}; border-radius:6px; padding:1px 7px; margin:4px 4px 0 0; }}
.tech-row {{ display:grid; grid-template-columns: 58px 1fr auto; gap:12px; align-items:center; padding:9px 0;
  border-bottom:1px solid {BORDER}; }}
.tech-row:last-child {{ border-bottom:none; }}
.tech-row .tid {{ font-family:{MONO}; font-size:.8rem; color:{TEXT}; }}
.tech-row .nm {{ color:{TEXT}; font-size:.88rem; font-weight:600; }}
.tech-row .sub {{ color:{TEXT_2}; font-size:.76rem; }}
.tech-row .det {{ font-size:.72rem; font-weight:700; padding:2px 8px; border-radius:999px; white-space:nowrap; }}
.det.yes {{ background:rgba(10,172,35,.15); color:#4fd162; border:1px solid rgba(10,172,35,.4); }}
.det.no {{ background:rgba(251,179,21,.12); color:{STATUS['warning']}; border:1px solid rgba(251,179,21,.4); }}

div[data-testid="stPlotlyChart"] {{ background:{SURFACE}; border:1px solid {BORDER}; border-radius:14px; padding:0; overflow:hidden; }}
div[data-testid="stDataFrame"] {{ border:1px solid {BORDER}; border-radius:12px; overflow:hidden; box-sizing:border-box; max-width:100%; }}
.footer {{ color:{TEXT_2}; font-size:.8rem; text-align:center; margin-top: 36px; }}
.footer a {{ color:{ACCENT}; text-decoration:none; }}
</style>
"""

SHIELD_SVG = """<svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="white" stroke-width="2"
stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
<path d="M9 12l2 2 4-4"/></svg>"""


def esc(value) -> str:
    return html.escape(str(value))


def section(title: str, subtitle: str = "") -> str:
    return f'<div class="section"><h3>{esc(title)}</h3><span>{esc(subtitle)}</span></div>'


def kpi(label: str, value: str, sub: str, color: str = ACCENT) -> str:
    return (f'<div class="card"><div class="kpi-accent" style="background:{color}"></div>'
            f'<div class="kpi-label">{esc(label)}</div><div class="kpi-value">{esc(value)}</div>'
            f'<div class="kpi-sub">{esc(sub)}</div></div>')


def fmt_int(n) -> str:
    return f"{int(n):,}"
