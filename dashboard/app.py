"""Security Telemetry Lakehouse dashboard.

Two pages:
  * SOC overview: the brief's five views, reading only the gold layer
  * Data pipeline: bronze and silver, data quality, raw event explorer

Run with:  streamlit run dashboard/app.py
"""

from __future__ import annotations

import sys
from pathlib import Path

import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # allow `streamlit run dashboard/app.py`

from dashboard.theme import CSS, SHIELD_SVG, TEXT_2  # noqa: E402
from dashboard.ui import html  # noqa: E402

st.set_page_config(page_title="Security Telemetry Lakehouse", page_icon="🛡️", layout="wide")
st.markdown(CSS, unsafe_allow_html=True)

views = Path(__file__).parent / "views"
page = st.navigation([
    st.Page(views / "soc.py", title="SOC overview", icon="🛡️", default=True),
    st.Page(views / "pipeline.py", title="Data pipeline", icon="🧱"),
], position="top")

with st.sidebar:
    html(f"""
    <div style="display:flex;gap:10px;align-items:center;margin:4px 0 14px">
      <div class="hero-logo" style="width:36px;height:36px;border-radius:10px">{SHIELD_SVG}</div>
      <div><b>Lakehouse</b><br><span style="color:{TEXT_2};font-size:.8rem">SOC telemetry</span></div>
    </div>""")

page.run()

with st.sidebar:
    st.divider()
    st.caption("Data: [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) · "
               "Windows Security, Sysmon and PowerShell logs recorded during simulated attacks.")
    if st.button("↻ Refresh data", width="stretch"):
        st.cache_data.clear()
        st.rerun()

html("""<div class="footer">© 2026 <a href="https://github.com/Ali141Abbas">Ali141Abbas</a> · MIT License ·
Built with Python, PostgreSQL and Streamlit ·
Data: <a href="https://github.com/OTRF/Security-Datasets">OTRF Security-Datasets</a> ·
Techniques: <a href="https://attack.mitre.org">MITRE ATT&amp;CK®</a></div>""")
