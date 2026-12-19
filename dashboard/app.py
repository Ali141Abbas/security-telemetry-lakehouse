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
from dashboard.attack import SOC_EVENTS, TACTICS, TECHNIQUES  # noqa: E402
from dashboard.theme import (  # noqa: E402
    ACCENT, CSS, LAYER, SEQUENTIAL, SERIES, SHIELD_SVG, STATUS, TEXT_2, esc, fmt_int, kpi, section,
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
except psycopg.OperationalError as exc:
    st.error("Can't reach PostgreSQL. Start it with `docker compose up -d`, then run the loader.")
    st.caption(str(exc))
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
    if st.button("↻ Refresh data", use_container_width=True):
        st.cache_data.clear()
        st.rerun()

ids = chosen or catalog["dataset_id"].tolist()
sel = catalog[catalog.dataset_id.isin(ids)]

head = cached(q.headline)(ids)
audit = cached(q.load_stats)(ids)
qf = cached(q.quality_findings)(ids)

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
  <span class="pill"><span class="dot"></span>Bronze layer live</span>
  <span class="pill">Phase 1 of 7</span>
  <span class="pill">PostgreSQL · Python · SQL</span>
</div>
""")

# --------------------------------------------------------------------------- pipeline
total_ms = int(audit["duration_ms"].sum()) if not audit.empty else 0
html(section("Medallion pipeline", "raw data lands untouched, then is cleaned and modeled"))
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
  <div class="stage pending" style="--c:{LAYER['silver']}">
    <div class="name">🥈 Silver <span class="badge next">PHASE 2</span></div>
    <div class="desc">Typed timestamps, normalised hosts; logons, processes, network</div>
    <div class="meta">4 staging tables</div>
  </div>
  <div class="arrow">→</div>
  <div class="stage pending" style="--c:{LAYER['gold']}">
    <div class="name">🥇 Gold <span class="badge next">PHASES 3–4</span></div>
    <div class="desc">Star schema plus detection marts mapped to MITRE ATT&amp;CK</div>
    <div class="meta">8 tables</div>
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
    st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})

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
    st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})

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
    st.plotly_chart(fig, use_container_width=True, config={"displayModeBar": False})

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
html(section("What silver needs to fix", "data-quality findings measured live on bronze"))
findings = [
    ("warning" if qf.missing_ts else "good", "Two timestamp fields",
     f"<code>{fmt_int(qf.missing_ts)}</code> events have no <code>@timestamp</code>; "
     f"<code>{fmt_int(qf.ts_fallback)}</code> of them carry <code>TimeCreated</code> instead. Silver coalesces both into one typed <code>event_time</code>."),
    ("warning" if qf.host_spellings > qf.hosts else "good", "Inconsistent host names",
     f"<code>{fmt_int(qf.host_spellings)}</code> spellings collapse to <code>{fmt_int(qf.hosts)}</code> real hosts "
     "(<code>WORKSTATION5</code> vs <code>workstation5.theshire.local</code>). Silver lower-cases and strips the domain."),
    ("warning" if qf.lower_channel else "good", "Channel casing",
     f"<code>{fmt_int(qf.lower_channel)}</code> events use <code>security</code> instead of <code>Security</code>. "
     "A filter on the exact string would silently miss them."),
    ("good" if rejected == 0 else "warning", "Clean parse",
     f"{fmt_int(rejected)} malformed lines out of {fmt_int(head.events + rejected)}. The loader would skip and count them rather than fail."),
]
c1, c2 = st.columns(2)
for i, (level, title, body) in enumerate(findings):
    icon = "!" if level == "warning" else "✓"
    with (c1 if i % 2 == 0 else c2):
        html(f'<div class="finding"><div class="ic {level}">{icon}</div><div><b>{title}</b><br>{body}</div></div>')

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
    use_container_width=True, hide_index=True, height=320,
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
    st.dataframe(audit, use_container_width=True, hide_index=True)

html("""<div class="footer">Built with Python, PostgreSQL and Streamlit ·
Data: <a href="https://github.com/OTRF/Security-Datasets">OTRF Security-Datasets</a> ·
Techniques: <a href="https://attack.mitre.org">MITRE ATT&amp;CK®</a></div>""")
