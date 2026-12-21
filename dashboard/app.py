"""Security Telemetry Lakehouse — SOC dashboard.

Phase 1: explores the bronze layer (raw Windows attack telemetry) and shows the
pipeline status. Run with:  streamlit run dashboard/app.py
"""

from __future__ import annotations

import sys
from pathlib import Path

import math

import pandas as pd
import plotly.graph_objects as go
import psycopg
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # allow `streamlit run dashboard/app.py`

from dashboard import queries as q  # noqa: E402
from ingestion.db import InsecureConnectionError  # noqa: E402
from dashboard.attack import SOC_EVENTS, TACTICS, TECHNIQUES  # noqa: E402
from dashboard.theme import (  # noqa: E402
    ACCENT, CSS, LAYER, SEQUENTIAL, SERIES, SEVERITY, SEVERITY_ICON, SHIELD_SVG, STATUS, TEXT_2, esc, fmt_int,
    kpi, section,
)

st.set_page_config(page_title="Security Telemetry Lakehouse", page_icon="🛡️", layout="wide")
st.markdown(CSS, unsafe_allow_html=True)

cached = st.cache_data(ttl=300, show_spinner=False)


def html(markup: str) -> None:
    # Strip indentation so Markdown never turns HTML into a code block.
    st.markdown("\n".join(line.strip() for line in markup.splitlines()), unsafe_allow_html=True)


# --------------------------------------------------------------------------- data
try:
    catalog = cached(q.datasets)()
except (psycopg.OperationalError, InsecureConnectionError) as exc:
    # Show a generic message: connection errors can reveal hosts and user names.
    st.error("Can't reach PostgreSQL. Start it with `docker compose up -d`, then run the loader.")
    print(f"dashboard: database connection failed: {exc}", file=sys.stderr)
    st.stop()

if catalog.empty:
    st.warning("Bronze is empty. Run `python -m ingestion.download` then `python -m ingestion.load_bronze`.")
    st.stop()

catalog["label"] = catalog.apply(lambda r: f"{r.technique_id} · {r.title}", axis=1)

# --------------------------------------------------------------------------- sidebar
with st.sidebar:
    html(f"""
    <div style="display:flex;gap:10px;align-items:center;margin:4px 0 18px">
      <div class="hero-logo" style="width:36px;height:36px;border-radius:10px">{SHIELD_SVG}</div>
      <div><b>Lakehouse</b><br><span style="color:{TEXT_2};font-size:.8rem">SOC telemetry</span></div>
    </div>""")
    chosen = st.multiselect(
        "Attack datasets",
        options=catalog["dataset_id"].tolist(),
        default=catalog["dataset_id"].tolist(),
        format_func=dict(zip(catalog.dataset_id, catalog.label)).get,
        help="Every view on the page updates with this filter.",
    )
    st.caption("Data: [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) · "
               "Windows Security, Sysmon and PowerShell logs recorded during simulated attacks.")
    if st.button("↻ Refresh data", width="stretch"):
        st.cache_data.clear()
        st.rerun()

ids = chosen or catalog["dataset_id"].tolist()
sel = catalog[catalog.dataset_id.isin(ids)]

head = cached(q.headline)(ids)
audit = cached(q.load_stats)(ids)
qf = cached(q.quality_findings)(ids)
silver = cached(q.silver_status)(ids) if cached(q.silver_ready)() else None
gold = cached(q.gold_status)(ids) if silver is not None and cached(q.gold_ready)() else None
marts = gold is not None and cached(q.marts_ready)()
phase = 4 if marts else 3 if gold is not None else 2 if silver is not None else 1

# --------------------------------------------------------------------------- hero
html(f"""
<div class="hero">
  <div class="hero-logo">{SHIELD_SVG}</div>
  <div>
    <h1>Security Telemetry Lakehouse</h1>
    <p>Raw Windows attack logs → clean, tested tables → answers for the SOC.
       Which hosts and users were targeted, with which techniques, and when?</p>
  </div>
</div>
<div style="margin:10px 0 4px">
  <span class="pill"><span class="dot"></span>{["Bronze layer live", "Bronze + silver live", "Bronze, silver + gold live", "Detections live"][phase - 1]}</span>
  <span class="pill">Phase {phase} of 7</span>
  <span class="pill">PostgreSQL · Python · SQL</span>
</div>
""")

# --------------------------------------------------------------------------- pipeline
total_ms = int(audit["duration_ms"].sum()) if not audit.empty else 0
html(section("Medallion pipeline", "raw data lands untouched, then is cleaned and modeled"))
if silver is not None:
    silver_rows = int(silver.stg_logons + silver.stg_process_creations + silver.stg_network_connections)
    silver_badge, silver_cls = '<span class="badge live">LIVE</span>', "stage"
    silver_meta = f"4 tables · {fmt_int(silver_rows)} rows"
else:
    silver_badge, silver_cls = '<span class="badge next">PHASE 2</span>', "stage pending"
    silver_meta = "4 staging tables"
if gold is not None:
    gold_badge, gold_cls = '<span class="badge live">LIVE</span>', "stage"
    gold_meta = "3 dims · 2 facts · 3 marts" if marts else "3 dims · 2 facts · marts next"
else:
    gold_badge, gold_cls = '<span class="badge next">PHASES 3–4</span>', "stage pending"
    gold_meta = "8 tables"
html(f"""
<div class="pipeline">
  <div class="stage" style="--c:{ACCENT}">
    <div class="name">📦 Source <span class="badge live">READY</span></div>
    <div class="desc">OTRF zipped JSON logs plus ATT&amp;CK metadata</div>
    <div class="meta">{len(sel)} datasets · {len(audit)} files</div>
  </div>
  <div class="arrow">→</div>
  <div class="stage" style="--c:{LAYER['bronze']}">
    <div class="name">🥉 Bronze <span class="badge live">LIVE</span></div>
    <div class="desc">Every event exactly as recorded, loaded with COPY, idempotent</div>
    <div class="meta">{fmt_int(head.events)} events · {total_ms/1000:.1f}s load</div>
  </div>
  <div class="arrow">→</div>
  <div class="{silver_cls}" style="--c:{LAYER['silver']}">
    <div class="name">🥈 Silver {silver_badge}</div>
    <div class="desc">Typed timestamps, normalised hosts; logons, processes, network</div>
    <div class="meta">{silver_meta}</div>
  </div>
  <div class="arrow">→</div>
  <div class="{gold_cls}" style="--c:{LAYER['gold']}">
    <div class="name">🥇 Gold {gold_badge}</div>
    <div class="desc">Star schema plus detection marts mapped to MITRE ATT&amp;CK</div>
    <div class="meta">{gold_meta}</div>
  </div>
</div>
""")

# --------------------------------------------------------------------------- KPIs
html(section("Bronze at a glance", f"{len(sel)} of {len(catalog)} datasets selected"))
span = ""
if head.first_seen is not None:
    span = f"{head.first_seen:%b %Y} – {head.last_seen:%b %Y}"
rejected = int(audit["rows_rejected"].sum()) if not audit.empty else 0
cols = st.columns(5)
cards = [
    ("Raw events", fmt_int(head.events), "JSON lines in bronze", SERIES[0]),
    ("Attack datasets", fmt_int(head.datasets), span or "—", SERIES[1]),
    ("Hosts", fmt_int(head.hosts), "names normalised", SERIES[2]),
    ("Distinct event IDs", fmt_int(head.event_ids), f"across {head.channels} log channels", SERIES[3]),
    ("Rejected lines", fmt_int(rejected), "malformed JSON skipped", STATUS["good"] if rejected == 0 else STATUS["warning"]),
]
for col, (label, value, sub, color) in zip(cols, cards):
    with col:
        html(kpi(label, value, sub, color))

# --------------------------------------------------------------------------- SOC events
html(section("SOC events the warehouse will model", "counts found in bronze"))
counts = cached(q.soc_event_counts)(ids)
lookup = {(r.family, r.event_id): r.events for r in counts.itertuples()}
cols = st.columns(6)
for col, (eid, fam, name, why) in zip(cols, SOC_EVENTS):
    n = lookup.get((fam, eid), 0)
    src = "Security" if fam == "security" else "Sysmon"
    with col:
        html(f"""<div class="evt"><span class="id">{eid}</span><span class="src">{src}</span>
        <div class="n">{fmt_int(n)}</div><div class="t">{esc(name)}</div><div class="w">{esc(why)}</div></div>""")

# --------------------------------------------------------------------------- charts
left, right = st.columns([1.15, 1])

with left:
    html(section("Events per attack dataset", "labelled with its MITRE ATT&CK technique"))
    d = sel.sort_values("events")
    fig = go.Figure(go.Bar(
        x=d.events, y=d.label, orientation="h", marker=dict(color=ACCENT),
        text=[fmt_int(v) for v in d.events], textposition="outside", textfont=dict(color=TEXT_2),
        cliponaxis=False,
        customdata=d[["dataset_id"]], hovertemplate="<b>%{y}</b><br>%{customdata[0]}<br>%{x:,} events<extra></extra>",
    ))
    fig.update_layout(height=340, barcornerradius=4,                       xaxis=dict(showgrid=True, title=None, range=[0, d.events.max() * 1.18]),
                      yaxis=dict(title=None, tickfont=dict(size=12)))
    st.plotly_chart(fig, width="stretch", config={"displayModeBar": False})

with right:
    html(section("Log channels", "where the events came from"))
    ch = cached(q.channels)(ids).head(8).sort_values("events")
    ch["short"] = ch.channel.str.replace("Microsoft-Windows-", "", regex=False).str.replace("/Operational", "", regex=False)
    fig = go.Figure(go.Bar(
        x=ch.events, y=ch.short, orientation="h", marker=dict(color=SERIES[2]),
        text=[fmt_int(v) for v in ch.events], textposition="outside", textfont=dict(color=TEXT_2),
        cliponaxis=False, customdata=ch[["channel"]],
        hovertemplate="<b>%{customdata[0]}</b><br>%{x:,} events<extra></extra>",
    ))
    fig.update_layout(height=340, barcornerradius=4,                       xaxis=dict(type="log", title=None, showgrid=True, range=[0, math.log10(ch.events.max()) + 0.6]),
                      yaxis=dict(title=None))
    st.plotly_chart(fig, width="stretch", config={"displayModeBar": False})

html(section("Attack activity", "events per 5 seconds since each recording started; bursts show the attack running"))
act = cached(q.activity)(ids)
if not act.empty:
    labels = dict(zip(catalog.dataset_id, catalog.label))
    pivot = act.pivot(index="dataset_id", columns="second", values="events").fillna(0)
    order = sel.sort_values("events")["dataset_id"]
    pivot = pivot.reindex([i for i in order if i in pivot.index])
    fig = go.Figure(go.Heatmap(
        z=pivot.values, x=pivot.columns, y=[labels[i] for i in pivot.index],
        colorscale=[[i / (len(SEQUENTIAL) - 1), c] for i, c in enumerate(SEQUENTIAL)],
        xgap=2, ygap=2, colorbar=dict(title=dict(text="events", font=dict(color=TEXT_2)), tickfont=dict(color=TEXT_2), thickness=10),
        hovertemplate="<b>%{y}</b><br>+%{x}s → %{z:,} events<extra></extra>",
    ))
    fig.update_layout(height=320, xaxis=dict(title="seconds since recording start", ticksuffix="s", showgrid=False),
                      yaxis=dict(showgrid=False, title=None))
    st.plotly_chart(fig, width="stretch", config={"displayModeBar": False})

# --------------------------------------------------------------------------- catalog
html(section("Dataset catalog", "each recording simulates one ATT&CK technique"))
rows = [sel.iloc[i:i + 4] for i in range(0, len(sel), 4)]
for chunk in rows:
    cols = st.columns(4)
    for col, r in zip(cols, chunk.itertuples()):
        tech = r.technique_id + (f".{r.sub_technique}" if pd.notna(r.sub_technique) and r.sub_technique else "")
        tactics = " · ".join(TACTICS.get(t, t) for t in (r.tactics or []))
        desc = (r.description or "").strip()
        desc = desc if len(desc) < 170 else desc[:167].rsplit(" ", 1)[0] + "…"
        with col:
            html(f"""<div class="ds"><span class="tech">{esc(tech)}</span>
            <h4>{esc(r.title)}</h4>
            <div class="tactics">{esc(TECHNIQUES.get(r.technique_id, ''))} — {esc(tactics)}</div>
            <p>{esc(desc)}</p>
            <div class="foot"><span>{esc(r.dataset_id)}</span><span><b>{fmt_int(r.events)}</b> events</span></div></div>""")
    st.write("")

# --------------------------------------------------------------------------- quality findings
if silver is None:
    html(section("What silver needs to fix", "data-quality findings measured live on bronze"))
else:
    html(section("Data quality: bronze → silver", "issues found in raw data, and their state after the silver models"))


def fixed(before_ok: bool, after_ok: bool | None) -> str:
    if after_ok:
        return "good"
    return "good" if before_ok else "warning"


after = silver
findings = [
    (fixed(qf.missing_ts == 0, after is not None and after.null_time == 0), "Two timestamp fields",
     f"<code>{fmt_int(qf.missing_ts)}</code> events have no <code>@timestamp</code>; "
     f"<code>{fmt_int(qf.ts_fallback)}</code> of them carry <code>TimeCreated</code> instead."
     + (f" <b>Silver:</b> one typed <code>event_time</code>, <code>{fmt_int(after.null_time)}</code> nulls." if after is not None
        else " Silver coalesces both into one typed <code>event_time</code>.")),
    (fixed(qf.host_spellings == qf.hosts, after is not None and after.host_spellings == qf.hosts), "Inconsistent host names",
     f"<code>{fmt_int(qf.host_spellings)}</code> spellings for <code>{fmt_int(qf.hosts)}</code> real hosts "
     "(<code>WORKSTATION5</code> vs <code>workstation5.theshire.local</code>)."
     + (f" <b>Silver:</b> <code>{fmt_int(after.host_spellings)}</code> clean host names." if after is not None
        else " Silver lower-cases and strips the domain.")),
    (fixed(qf.lower_channel == 0, after is not None and after.mixed_case == 0), "Channel casing",
     f"<code>{fmt_int(qf.lower_channel)}</code> events use <code>security</code> instead of <code>Security</code>."
     + (" <b>Silver:</b> one lower-case <code>channel</code> plus a <code>log_source</code> family."
        if after is not None else " A filter on the exact string would silently miss them.")),
    ("good" if rejected == 0 else "warning", "Clean parse",
     f"{fmt_int(rejected)} malformed lines out of {fmt_int(head.events + rejected)}. The loader would skip and count them rather than fail."),
]
c1, c2 = st.columns(2)
for i, (level, title, body) in enumerate(findings):
    icon = "!" if level == "warning" else "✓"
    with (c1 if i % 2 == 0 else c2):
        html(f'<div class="finding"><div class="ic {level}">{icon}</div><div><b>{title}</b><br>{body}</div></div>')

# --------------------------------------------------------------------------- silver preview
if silver is not None:
    html(section("Silver preview", "first answers from the cleaned staging tables"))
    left, right = st.columns(2)
    with left:
        lo = cached(q.logon_outcomes)(ids)
        fig = go.Figure()
        for outcome, color in (("Success", SERIES[0]), ("Failure", SERIES[1])):
            part = lo[lo.outcome == outcome]
            fig.add_bar(x=part.attempts, y=part.logon_type, name=outcome, orientation="h",
                        marker=dict(color=color), text=part.attempts, textposition="outside",
                        textfont=dict(color=TEXT_2), cliponaxis=False,
                        hovertemplate=f"<b>%{{y}}</b><br>{outcome}: %{{x}}<extra></extra>")
        fig.update_layout(height=300, barmode="group", barcornerradius=4, bargap=0.3, bargroupgap=0.08,
                          title=dict(text="Logon attempts by type", font=dict(size=14), x=0.01),
                          margin=dict(t=48, l=24), legend=dict(orientation="h", x=1, xanchor="right", y=1.16),
                          xaxis=dict(title=None, range=[0, lo.attempts.max() * 1.2 if not lo.empty else 1]),
                          yaxis=dict(title=None, categoryorder="total ascending"))
        st.plotly_chart(fig, width="stretch", config={"displayModeBar": False})
    with right:
        tp = cached(q.top_processes)(ids).sort_values("starts")
        fig = go.Figure(go.Bar(
            x=tp.starts, y=tp.process_name, orientation="h", marker=dict(color=ACCENT),
            text=tp.starts, textposition="outside", textfont=dict(color=TEXT_2), cliponaxis=False,
            customdata=tp[["hosts"]], hovertemplate="<b>%{y}</b><br>%{x} starts on %{customdata[0]} host(s)<extra></extra>",
        ))
        fig.update_layout(height=300, barcornerradius=4, margin=dict(t=48),
                          title=dict(text="Most-launched processes · 4688 and Sysmon 1", font=dict(size=14), x=0.01),
                          xaxis=dict(title=None, range=[0, tp.starts.max() * 1.2 if not tp.empty else 1]),
                          yaxis=dict(title=None, tickfont=dict(family="JetBrains Mono, monospace", size=12)))
        st.plotly_chart(fig, width="stretch", config={"displayModeBar": False})

# --------------------------------------------------------------------------- gold
if gold is not None:
    html(section("Gold: who was targeted, and how", "star schema · facts joined to host, user and ATT&CK technique dimensions"))
    cols = st.columns(4)
    gold_cards = [
        ("Hosts", fmt_int(gold.dim_hosts), "gold.dim_hosts", LAYER["gold"]),
        ("Accounts", fmt_int(gold.dim_users), "one per person across all logs", LAYER["gold"]),
        ("Logon attempts", fmt_int(gold.fct_logons), "gold.fct_logons", LAYER["gold"]),
        ("Process executions", fmt_int(gold.fct_process_executions),
         f"from {fmt_int(gold.process_events)} log events · {fmt_int(gold.seen_by_both)} logged twice", LAYER["gold"]),
    ]
    for col, (label, value, sub, color) in zip(cols, gold_cards):
        with col:
            html(kpi(label, value, sub, color))
    st.write("")
    left, right = st.columns([1.3, 1])
    with left:
        mx = cached(q.technique_host_matrix)(ids)
        if not mx.empty:
            pv = mx.pivot(index="technique", columns="host", values="events").fillna(0)
            pv = pv.loc[pv.sum(axis=1).sort_values().index]
            text = [[fmt_int(v) if v else "" for v in row] for row in pv.values]
            fig = go.Figure(go.Heatmap(
                z=pv.values, x=[c.replace("workstation", "wks-") for c in pv.columns], y=pv.index, text=text, texttemplate="%{text}",
                textfont=dict(color="#ffffff", size=12),
                # stop before the palest step so white cell labels stay readable
                colorscale=[[i / (len(SEQUENTIAL) - 2), c] for i, c in enumerate(SEQUENTIAL[:-1])],
                xgap=3, ygap=3, showscale=False,
                hovertemplate="<b>%{y}</b><br>%{x}: %{z:,} logons + executions<extra></extra>",
            ))
            fig.update_layout(height=330, margin=dict(t=48, r=16),
                              title=dict(text="Technique × host · logons and process executions (wks = workstation)", font=dict(size=14), x=0.01),
                              xaxis=dict(showgrid=False, side="bottom", tickangle=0, tickfont=dict(family="JetBrains Mono, monospace", size=10)),
                              yaxis=dict(showgrid=False, title=None))
            st.plotly_chart(fig, width="stretch", config={"displayModeBar": False})
    with right:
        acc = cached(q.targeted_accounts)(ids)
        top = int(max(acc.logons.max(), acc.processes.max(), 1)) if not acc.empty else 1
        st.dataframe(
            acc.drop(columns=["hosts", "kind"]), hide_index=True, width="stretch", height=330,
            column_config={
                "account_name": st.column_config.TextColumn("Account", width=150),
                "logons": st.column_config.ProgressColumn("Logons", format="%d", min_value=0, max_value=top, width=105),
                "failed": st.column_config.NumberColumn("Failed", format="%d", help="Failed logon attempts (4625)", width=58),
                "processes": st.column_config.NumberColumn("Processes", format="%d", width=78),
            },
        )
        st.caption("Accounts sorted by failed logons. In the T1110 dataset, seven accounts each fail once within 12 ms on workstation5: a password spray.")

# --------------------------------------------------------------------------- detections
if marts:
    bursts = cached(q.failed_logon_bursts)(ids)
    sus = cached(q.suspicious_commands)(ids)
    tsum = cached(q.technique_summary)(ids)
    html(section("Detections", "SQL rules over gold: window-function burst detection and command-line pattern matching"))
    cols = st.columns(4)
    det_cards = [
        ("Suspicious commands", fmt_int(len(sus)), f"{fmt_int((sus.severity == 'critical').sum())} critical", STATUS["critical"]),
        ("Failed-logon bursts", fmt_int(len(bursts)), "5+ failures in 10 min", STATUS["serious"]),
        ("Accounts sprayed", fmt_int(bursts.distinct_users.sum() if not bursts.empty else 0), "targeted inside a burst", STATUS["warning"]),
        ("Techniques detected", f"{int(tsum.detected.sum())}/{len(tsum)}", "simulations caught by a rule",
         STATUS["good"] if len(tsum) and tsum.detected.all() else STATUS["warning"]),
    ]
    for col, (label, value, sub, color) in zip(cols, det_cards):
        with col:
            html(kpi(label, value, sub, color))
    st.write("")
    left, right = st.columns([1, 1.25])
    with left:
        for b in bursts.itertuples():
            sev = SEVERITY["critical"] if b.distinct_users >= 5 else SEVERITY["high"]
            label = "Password spray" if b.pattern == "password_spray" else "Brute force"
            src = f"host <b>{esc(b.source_key)}</b> (no source IP: local logons)" if b.source_type == "host" \
                else f"IP <b>{esc(b.source_key)}</b>"
            chips = "".join(f'<span class="chip">{esc(u)}</span>' for u in (b.targeted_users or "").split(", "))
            outcome = "A later logon by a targeted account <b>succeeded</b>." if b.followed_by_success \
                else "No targeted account logged on successfully afterwards."
            html(f"""<div class="alert" style="--sev:{sev}">
            <div class="hd"><span class="sev">{label}</span><span class="ttl">{fmt_int(b.failed_attempts)} failed logons · {fmt_int(b.distinct_users)} accounts</span>
            <span class="when">{b.window_start:%Y-%m-%d %H:%M:%S} UTC</span></div>
            <div class="body">From {src} in <b>{float(b.duration_seconds) * 1000:.0f} ms</b> · {esc(b.technique_id)} · {outcome}<br>{chips}</div></div>""")
        if bursts.empty:
            st.info("No failed-logon bursts in the selected datasets.")
        rows = "".join(
            f"""<div class="tech-row"><span class="tid">{esc(t.technique_id)}</span>
            <div><div class="nm">{esc(t.technique_name)}</div>
            <div class="sub">{esc(t.primary_tactic)} · {fmt_int(t.total_events)} events · {fmt_int(t.hosts)} hosts · {fmt_int(t.suspicious_commands)} commands · {fmt_int(t.failed_logon_bursts)} bursts</div></div>
            <span class="det {'yes' if t.detected else 'no'}">{'✓ DETECTED' if t.detected else '! MISSED'}</span></div>"""
            for t in tsum.itertuples())
        html(f'<div class="card" style="min-height:0;padding:6px 16px"><div class="kpi-label" style="margin:10px 0 2px">Coverage · mart_technique_summary</div>{rows}</div>')
    with right:
        view = sus.assign(severity=sus.severity.map(lambda s: f"{SEVERITY_ICON.get(s, '')} {s}"))
        st.dataframe(
            view[["severity", "event_time", "host", "account", "lineage", "rules", "command_line"]],
            hide_index=True, width="stretch", height=min(560, 38 + 35 * max(len(view), 3)),
            column_config={
                "severity": st.column_config.TextColumn("Severity", width=95),
                "event_time": st.column_config.DatetimeColumn("Time (UTC)", format="MM-DD HH:mm:ss", width=110),
                "host": st.column_config.TextColumn("Host", width=105),
                "account": st.column_config.TextColumn("Account", width=130),
                "lineage": st.column_config.TextColumn("Parent > process", width=170),
                "rules": st.column_config.TextColumn("Rules", width=85,
                    help="SC01 encoded PowerShell · SC02 hidden PowerShell · SC03 LOLBin download · SC04 LSASS dump · "
                         "SC05 account created · SC06 WMIC remote exec · SC07 script host · SC08 offensive tool · SC09 WMI-spawned shell"),
                "command_line": st.column_config.TextColumn("Command line", width="large"),
            },
        )
        st.caption("Search with the 🔍 icon on the table. Hover a column header for rule definitions.")

# --------------------------------------------------------------------------- explorer
html(section("Raw event explorer", "peek at bronze rows exactly as recorded"))
c1, c2 = st.columns([1, 3])
with c1:
    options = {"All events": None, **{f"{e} · {n}": e for e, _, n, _ in SOC_EVENTS}}
    pick = st.selectbox("Event ID", list(options), index=1)
with c2:
    st.caption("Showing the first 200 matching events in time order. Expand a row's payload to see every field.")
sample = cached(q.sample_events)(ids, options[pick])
st.dataframe(
    sample.drop(columns=["payload"]),
    width="stretch", hide_index=True, height=320,
    column_config={
        "event_time": st.column_config.DatetimeColumn("Time (UTC)", format="YYYY-MM-DD HH:mm:ss"),
        "dataset_id": "Dataset", "hostname": "Host", "channel": "Channel",
        "event_id": st.column_config.NumberColumn("Event ID", format="%d"),
        "detail": st.column_config.TextColumn("Command line / user / destination", width="large"),
    },
)
if not sample.empty:
    with st.expander("First event payload (JSON)"):
        st.json(sample.iloc[0].payload, expanded=False)

with st.expander("Load audit · bronze.load_audit"):
    st.dataframe(audit, width="stretch", hide_index=True)

html("""<div class="footer">Built with Python, PostgreSQL and Streamlit ·
Data: <a href="https://github.com/OTRF/Security-Datasets">OTRF Security-Datasets</a> ·
Techniques: <a href="https://attack.mitre.org">MITRE ATT&amp;CK®</a></div>""")
