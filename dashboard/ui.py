"""Small helpers shared by the dashboard pages."""

from __future__ import annotations

import streamlit as st

from dashboard.theme import SHIELD_SVG, esc

cached = st.cache_data(ttl=300, show_spinner=False)


def html(markup: str) -> None:
    """Render trusted HTML. Any data value inside must already be escaped with esc()."""
    # Strip indentation so Markdown never turns HTML into a code block.
    st.markdown("\n".join(line.strip() for line in markup.splitlines()), unsafe_allow_html=True)


def hero(title: str, subtitle: str, pills: list[tuple[str | None, str]]) -> None:
    pill_html = "".join(
        f'<span class="pill">{"<span class=dot></span>" if kind == "dot" else ""}{esc(text)}</span>'
        for kind, text in pills
    )
    html(f"""
    <div class="hero">
      <div class="hero-logo">{SHIELD_SVG}</div>
      <div><h1>{esc(title)}</h1><p>{esc(subtitle)}</p></div>
    </div>
    <div style="margin:10px 0 4px">{pill_html}</div>
    """)


_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def safe_csv(df) -> bytes:
    """CSV for download, safe to open in a spreadsheet.

    Attack data is attacker-controlled: a command line starting with "=", "+",
    "-" or "@" would run as a formula in Excel (CSV injection). Such cells get a
    leading apostrophe, which spreadsheets show as text.
    """
    out = df.copy()
    for col in out.columns:
        if out[col].dtype == object or str(out[col].dtype) in ("str", "string"):
            out[col] = out[col].map(
                lambda v: "'" + v if isinstance(v, str) and v.startswith(_FORMULA_START) else v)
    return out.to_csv(index=False).encode()
