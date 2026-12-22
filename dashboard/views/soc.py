"""SOC overview: the five views from the project brief, reading only gold.

1. Headline numbers      2. Events over time      3. Techniques observed
4. Failed-logon bursts   5. Suspicious commands (searchable)

One row of filters (technique and host) above the views updates every one of them.
"""

from __future__ import annotations

import sys

import plotly.graph_objects as go
import psycopg
import streamlit as st

from dashboard import soc_queries as sq
from dashboard.theme import (
    ACCENT, BORDER, LAYER, SEQUENTIAL, SERIES, SEVERITY, SEVERITY_ICON, STATUS, SURFACE, TEXT_2, esc, fmt_int,
    kpi, section,
)
from dashboard.ui import cached, hero, html, safe_csv
from ingestion.db import InsecureConnectionError

CHART = {"displayModeBar": False}

# --------------------------------------------------------------------------- data + filters
try:
    tech_opts, host_opts = cached(sq.filter_options)()
except (psycopg.OperationalError, InsecureConnectionError, psycopg.errors.UndefinedTable) as exc:
    print(f"dashboard: gold layer unavailable: {exc}", file=sys.stderr)
    st.error("The gold layer isn't available. Run `python -m pipeline.run_sql`, then refresh.")
    st.stop()

# Colour follows the technique, never its rank, so filtering never repaints a series.
TECH_COLOR = {t: SERIES[i % len(SERIES)] for i, t in enumerate(tech_opts.technique_id)}
tech_label = {r.technique_id: f"{r.technique_id} · {r.technique_name}" for r in tech_opts.itertuples()}
host_label = {r.host_id: r.host_name + (" (DC)" if r.is_domain_controller else "") for r in host_opts.itertuples()}

hero("SOC overview",
     "Which hosts and users were targeted, what techniques were used, and when?",
     [("dot", "Reading gold only"), (None, f"{len(tech_opts)} ATT&CK techniques · {len(host_opts)} hosts"),
      (None, "Simulated attacks · OTRF")])

f1, f2 = st.columns([1.4, 1])
with f1:
    picked_tech = st.multiselect("Technique", list(tech_label), format_func=tech_label.get,
                                 placeholder="All techniques", help="Leave empty for all. Updates every view.")
with f2:
    picked_host = st.multiselect("Host", list(host_label), format_func=host_label.get,
                                 placeholder="All hosts", help="Leave empty for all. Updates every view.")
T = picked_tech or list(tech_label)
H = picked_host or list(host_label)

# --------------------------------------------------------------------------- 1. headline numbers
h = cached(sq.headline)(T, H)
html(section("Headline numbers", "for the current filter"))
cards = [
    ("Events", fmt_int(h.events), "log lines", SERIES[0]),
    ("Hosts", fmt_int(h.hosts), "with activity", SERIES[2]),
    ("Accounts", fmt_int(h.users), "logons + processes", SERIES[6]),
    ("Techniques", fmt_int(h.techniques), "MITRE ATT&CK", SERIES[3]),
    ("Flagged", fmt_int(h.suspicious), f"{fmt_int(h.critical)} critical", STATUS["critical"]),
    ("Logon bursts", fmt_int(h.bursts), f"{fmt_int(h.failed_logons)} failed logons", STATUS["serious"]),
]
for col, (label, value, sub, color) in zip(st.columns(6), cards):
    with col:
        html(kpi(label, value, sub, color))

# --------------------------------------------------------------------------- 2. events over time
html(section("Events over time",
             "events per 5 s, each recording aligned to its own start · ◆ marks a suspicious command"))
vol = cached(sq.event_volume)(T, H)
pts = cached(sq.detection_points)(T, H)
if vol.empty:
    st.info("No events for this filter.")
else:
    fig = go.Figure()
    for tid, part in vol.groupby("technique_id", sort=False):
        name = tech_label[tid]
        fig.add_scatter(
            x=part.seconds_since_start, y=part.events, mode="lines", name=name,
            line=dict(color=TECH_COLOR[tid], width=2),
            hovertemplate=f"{esc(name)}: %{{y:,}}<extra></extra>",
        )
    if not pts.empty:
        # place each detection on its technique's line at the nearest 5 s bucket
        lookup = {(r.technique_id, r.seconds_since_start): r.events for r in vol.itertuples()}
        ys = [lookup.get((r.technique_id, int(float(r.seconds_since_start) // 5 * 5)), 0) for r in pts.itertuples()]
        fig.add_scatter(
            x=pts.seconds_since_start.astype(float), y=ys, mode="markers", name="Suspicious command", showlegend=False,
            marker=dict(symbol="diamond", size=11, color=[TECH_COLOR[t] for t in pts.technique_id],
                        line=dict(color=SURFACE, width=2)),
            customdata=pts[["severity", "process_name", "rule_names"]],
            hovertemplate="◆ %{customdata[0]} · %{customdata[1]}<br>%{customdata[2]}<extra></extra>",
        )
    fig.update_layout(height=380, hovermode="x unified", margin=dict(t=16, r=24, b=40, l=16),
                      legend=dict(orientation="h", y=-0.22, x=0),
                      xaxis=dict(title="seconds since recording start", ticksuffix="s", showgrid=False,
                                 showspikes=True, spikecolor=BORDER, spikethickness=1),
                      yaxis=dict(title="events / 5 s", rangemode="tozero"))
    st.plotly_chart(fig, width="stretch", config=CHART)

# --------------------------------------------------------------------------- 3. techniques observed
left, right = st.columns([1, 1])
with left:
    html(section("Techniques observed", "events per ATT&CK technique, with detections"))
    to = cached(sq.techniques_observed)(T, H).sort_values("events")
    if not to.empty:
        labels = [f"{fmt_int(e)}  ·  {s} cmd · {b} burst" for e, s, b in zip(to.events, to.suspicious, to.bursts)]
        fig = go.Figure(go.Bar(
            x=to.events, y=[tech_label[t] for t in to.technique_id], orientation="h",
            marker=dict(color=[TECH_COLOR[t] for t in to.technique_id]),
            text=labels, textposition="outside", textfont=dict(color=TEXT_2, size=11), cliponaxis=False,
            customdata=to[["primary_tactic", "hosts"]],
            hovertemplate="<b>%{y}</b><br>%{customdata[0]}<br>%{x:,} events on %{customdata[1]} host(s)<extra></extra>",
        ))
        fig.update_layout(height=330, barcornerradius=4, margin=dict(r=150, t=12),
                          xaxis=dict(title=None, range=[0, to.events.max() * 1.05]), yaxis=dict(title=None))
        st.plotly_chart(fig, width="stretch", config=CHART)
with right:
    html(section("Who was targeted", "technique × host, events"))
    mx = cached(sq.technique_host_matrix)(T, H)
    if not mx.empty:
        pv = mx.pivot(index="technique", columns="host", values="events").fillna(0)
        pv = pv.loc[pv.sum(axis=1).sort_values().index]
        text = [[fmt_int(v) if v else "" for v in row] for row in pv.values]
        fig = go.Figure(go.Heatmap(
            z=pv.values, x=[c.replace("workstation", "wks-") for c in pv.columns], y=pv.index,
            text=text, texttemplate="%{text}", textfont=dict(color="#ffffff", size=11),
            colorscale=[[i / (len(SEQUENTIAL) - 2), c] for i, c in enumerate(SEQUENTIAL[:-1])],
            xgap=3, ygap=3, showscale=False,
            hovertemplate="<b>%{y}</b><br>%{x}: %{z:,} events<extra></extra>",
        ))
        fig.update_layout(height=330, margin=dict(t=12, r=16),
                          xaxis=dict(showgrid=False, tickangle=0, tickfont=dict(family="JetBrains Mono, monospace", size=11)),
                          yaxis=dict(showgrid=False, title=None))
        st.plotly_chart(fig, width="stretch", config=CHART)

# --------------------------------------------------------------------------- 4. failed-logon bursts
left, right = st.columns([1, 1])
with left:
    html(section("Failed-logon bursts", "5+ failures from one source within 10 minutes"))
    bursts = cached(sq.failed_logon_bursts)(T, H)
    if bursts.empty:
        st.info("No source crossed the threshold for this filter.")
    for b in bursts.itertuples():
        sev = SEVERITY["critical"] if b.distinct_users >= 5 else SEVERITY["high"]
        label = "Password spray" if b.pattern == "password_spray" else "Brute force"
        src = (f"host <b>{esc(b.source_key)}</b> (local logons carry no source IP)" if b.source_type == "host"
               else f"IP <b>{esc(b.source_key)}</b>")
        outcome = ("A targeted account <b>logged on successfully</b> within the hour." if b.followed_by_success
                   else "No targeted account logged on successfully afterwards.")
        html(f"""<div class="alert" style="--sev:{sev}">
        <div class="hd"><span class="sev">{label}</span>
        <span class="ttl">{fmt_int(b.failed_attempts)} failed logons · {fmt_int(b.distinct_users)} accounts</span>
        <span class="when">{b.window_start:%Y-%m-%d %H:%M:%S} UTC</span></div>
        <div class="body">From {src} in <b>{float(b.duration_seconds) * 1000:.0f} ms</b> · {esc(b.technique_id)} ·
        {outcome}</div></div>""")
    if not bursts.empty:
        attempts = cached(sq.burst_attempts)(T, H)
        st.dataframe(
            attempts.drop(columns=["burst_id"]).assign(offset_ms=lambda d: d.offset_ms.map(lambda v: f"+{v} ms")),
            hide_index=True, width="stretch", height=min(388, 38 + 35 * max(len(attempts), 1)),
            column_config={
                "offset_ms": st.column_config.TextColumn("After start", width=90),
                "account_name": st.column_config.TextColumn("Account", width=150),
                "logon_type_name": st.column_config.TextColumn("Logon type", width=95),
                "reason": st.column_config.TextColumn("Failure reason"),
            },
        )
with right:
    html(section("Targeted accounts", "sorted by flagged commands, then failed logons"))
    acc = cached(sq.targeted_accounts)(T, H)
    top = int(max(acc.logons.max(), acc.processes.max(), 1)) if not acc.empty else 1
    st.dataframe(
        acc.drop(columns=["kind"]), hide_index=True, width="stretch", height=min(388, 38 + 35 * max(len(acc), 3)),
        column_config={
            "account_name": st.column_config.TextColumn("Account", width=170),
            "logons": st.column_config.ProgressColumn("Logons", format="%d", min_value=0, max_value=top, width=100),
            "failed": st.column_config.NumberColumn("Failed", format="%d", width=58),
            "processes": st.column_config.NumberColumn("Procs", format="%d", width=58),
            "flagged": st.column_config.NumberColumn("Flagged", format="%d", width=64,
                                                     help="Suspicious commands run by this account"),
        },
    )

# --------------------------------------------------------------------------- 5. suspicious commands
RULE_HELP = ("SC01 encoded PowerShell · SC02 hidden PowerShell · SC03 LOLBin download · SC04 LSASS dump · "
             "SC05 account created · SC06 WMIC remote exec · SC07 script host · SC08 offensive tool · "
             "SC09 WMI-spawned shell")
html(section("Suspicious commands", "process starts matching a detection rule; search and filter by severity"))
c1, c2 = st.columns([2, 1])
with c1:
    search = st.text_input("Search", placeholder="command line, host, account or rule, e.g. lsass, -enc, net user",
                           max_chars=100, label_visibility="collapsed")
with c2:
    sev_pick = st.pills("Severity", ["critical", "high", "medium"], selection_mode="multi",
                        default=["critical", "high", "medium"], format_func=lambda s: f"{SEVERITY_ICON[s]} {s}",
                        label_visibility="collapsed")
sus = cached(sq.suspicious_commands)(T, H, search.strip(), sev_pick or ["critical", "high", "medium"])
st.caption(f"{fmt_int(len(sus))} flagged process starts")
CMD_SHOWN = 260  # encoded PowerShell runs to thousands of characters; the CSV has them all


def shown_command(cmd: str) -> str:
    text = esc(cmd[:CMD_SHOWN]).replace("\n", "&#10;")
    if len(cmd) > CMD_SHOWN:
        text += f'<span class="more"> … +{len(cmd) - CMD_SHOWN:,} more characters</span>'
    return text


if sus.empty:
    st.info("No flagged commands match this filter.")
else:
    rows = "".join(
        f'''<div class="cmd" style="--sev:{SEVERITY.get(r.severity, SEVERITY["low"])}">
        <div class="m"><span class="sv">{esc(r.severity)}</span><span>{r.event_time:%Y-%m-%d %H:%M:%S} UTC</span>
        <span><b>{esc(r.host)}</b></span><span>{esc(r.account)}</span><span>{esc(r.lineage)}</span>
        <span class="r" title="{esc(RULE_HELP)}">{esc(r.rules)}</span></div>
        <code>{shown_command(r.command_line)}</code></div>'''
        for r in sus.itertuples())
    html(f'<div class="cmds">{rows}</div>')
    st.download_button("Download as CSV", safe_csv(sus), "suspicious_commands.csv",
                       "text/csv", icon=":material/download:")
