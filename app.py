"""AI Scam Shield - Detect. Explain. Prevent."""
import html
import json
from datetime import datetime
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from modules import ai_engine, risk_engine, safety_advisor, scam_detector, url_analyzer
from utils.validators import clean_text, redact

st.set_page_config(page_title="AI Scam Shield", page_icon="🛡️", layout="wide")

LEVEL_ORDER = ["Low", "Medium", "High", "Critical"]
LEVEL_COLOR = {"Low": "#2e9e5b", "Medium": "#e0a100", "High": "#e8672a", "Critical": "#d32f2f"}
SAMPLES = json.loads((Path(__file__).parent / "data" / "sample_cases.json").read_text(encoding="utf-8"))
KINDS = {"message": "msg_input", "url": "url_input", "offer": "offer_input"}

st.session_state.setdefault("history", [])
st.session_state.setdefault("ai_cache", {})


# ---------- helpers ----------
def load_sample(key, text):
    st.session_state[key] = text


def run_scan(kind, raw, use_ai):
    text, truncated = clean_text(raw)
    if not text:
        st.warning("Please enter something to analyze.")
        return
    try:
        findings = url_analyzer.analyze_url_input(text) if kind == "url" else scam_detector.analyze_text(text)
    except ValueError as exc:
        st.error(str(exc))
        return
    assessment = risk_engine.assess(findings)
    with st.spinner("Preparing explanation..."):
        ai = ai_engine.explain(kind, redact(text), assessment, use_ai=use_ai, cache=st.session_state["ai_cache"])
    report = {"kind": kind, "text": text, "truncated": truncated, "assessment": assessment,
              "ai": ai, "advice": safety_advisor.advise(assessment),
              "time": datetime.now().strftime("%H:%M:%S")}
    st.session_state["report_" + kind] = report
    st.session_state["history"].append({"time": report["time"], "type": kind, "level": assessment["level"],
                                         "category": assessment["category"], "score": assessment["score"]})


def highlight(text, findings):
    spans = sorted((s, e) for f in findings for s, e in f.get("spans", []))
    merged = []
    for s, e in spans:
        if merged and s <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e])
    out, pos = [], 0
    for s, e in merged:
        out += [html.escape(text[pos:s]), "<mark style='background:#ffd54f;color:#000;padding:0 2px;border-radius:3px'>",
                html.escape(text[s:e]), "</mark>"]
        pos = e
    out.append(html.escape(text[pos:]))
    return ("<div style='white-space:pre-wrap;padding:12px;border:1px solid rgba(128,128,128,.4);"
            "border-radius:8px;line-height:1.6'>" + "".join(out) + "</div>")


def gauge(score, level):
    fig = go.Figure(go.Indicator(
        mode="gauge+number", value=score, title={"text": "Risk score"},
        gauge={"axis": {"range": [0, 100]}, "bar": {"color": LEVEL_COLOR[level]},
               "steps": [{"range": [0, 25], "color": "rgba(46,158,91,.2)"}, {"range": [25, 50], "color": "rgba(224,161,0,.2)"},
                         {"range": [50, 75], "color": "rgba(232,103,42,.2)"}, {"range": [75, 100], "color": "rgba(211,47,47,.2)"}]}))
    fig.update_layout(height=250, margin=dict(l=20, r=20, t=50, b=10))
    return fig


def text_report(r):
    a, ex = r["assessment"], r["ai"]["explanation"]
    lines = ["AI SCAM SHIELD REPORT", f"Time: {r['time']}  Type: {r['kind']}",
             f"Risk: {a['level']} ({a['score']}/100)  Category: {a['category']}  Confidence: {a['confidence']}", "",
             "Summary: " + ex["summary"], "", "Warning signs:"]
    lines += [f"- {f['explanation']}" for f in a["findings"]]
    lines += ["", "What to do:"] + [f"- {x}" for x in r["advice"]["actions"]]
    lines += ["", "Automated analysis. It can be wrong and never proves a message is safe."]
    return "\n".join(lines)


def render_report(r):
    a, ex, adv = r["assessment"], r["ai"]["explanation"], r["advice"]
    color = LEVEL_COLOR[a["level"]]
    st.markdown(f"<div style='padding:10px 16px;border-radius:10px;background:{color};color:#fff;font-size:1.3rem;font-weight:700'>"
                f"{a['level']} risk</div>", unsafe_allow_html=True)
    c1, c2 = st.columns([1, 1])
    c1.plotly_chart(gauge(a["score"], a["level"]), width="stretch", key=f"gauge_{r['kind']}")
    with c2:
        st.metric("Scam type", a["category"])
        st.metric("Confidence", a["confidence"])
        st.metric("Warning signs found", len(a["findings"]))
    if r["truncated"]:
        st.info("Input was very long, so only the first 5,000 characters were analyzed.")
    if r["ai"]["note"]:
        st.caption("ℹ️ " + r["ai"]["note"])

    st.subheader("Summary")
    st.write(ex["summary"])
    if ex["plain_language"]:
        st.info("In plain words: " + ex["plain_language"])
    if a["level"] == "Low" and r["kind"] == "url":
        st.warning("No strong warning signs found in the address. This does NOT mean the site is safe. Verify independently.")

    if r["kind"] != "url":
        st.markdown("**Flagged phrases in your text**")
        st.markdown(highlight(r["text"], a["findings"]), unsafe_allow_html=True)

    with st.expander("Why this looks risky", expanded=bool(a["findings"])):
        for f in a["findings"]:
            ev = "; ".join(dict.fromkeys(f["evidence"]))[:160]
            st.markdown(f"- **{f['tactic']}**: {f['explanation']}" + (f"  \n  _Evidence:_ `{ev}`" if ev else ""))
        if a["boosts"]:
            st.markdown("**Risky combination:** " + "; ".join(a["boosts"]))
        if r["ai"]["source"] == "ai" and ex["why_risky"]:
            st.markdown("**AI context**")
            for x in ex["why_risky"]:
                st.markdown(f"- {x}")
    if a["tactics"]:
        st.markdown("**Social-engineering tactics used:** " + ", ".join(a["tactics"]))

    st.subheader("What to do now")
    for i, x in enumerate(dict.fromkeys(adv["actions"] + (ex["what_to_do"] if r["ai"]["source"] == "ai" else []))):
        st.checkbox(x, key=f"chk_{r['kind']}_{r['time']}_{i}")
    st.markdown(f"**{adv['helpline']}**")
    st.markdown(" · ".join(f"[{n}]({u})" for n, u in adv["report_links"]))
    st.download_button("Download report (.txt)", text_report(r), file_name="scam_shield_report.txt", key=f"dl_{r['kind']}")
    st.caption("Automated analysis can be wrong. It never proves something is safe. When in doubt, verify through an official channel.")


def scan_tab(kind, title, placeholder, height, use_ai):
    key = KINDS[kind]
    st.markdown(title)
    samples = [s for s in SAMPLES if s["kind"] == kind]
    st.caption("Try a sample:")
    cols = st.columns(len(samples))
    for col, s in zip(cols, samples):
        col.button(s["label"], key=f"s_{s['id']}", on_click=load_sample, args=(key, s["text"]), width="stretch")
    if kind == "url":
        raw = st.text_input("URL to check (it will NOT be opened)", key=key, placeholder=placeholder)
    else:
        raw = st.text_area("Paste the content", key=key, height=height, placeholder=placeholder, max_chars=5000)
    if st.button("🔍 Analyze", key=f"go_{kind}", type="primary"):
        run_scan(kind, raw, use_ai)
    if "report_" + kind in st.session_state:
        st.divider()
        render_report(st.session_state["report_" + kind])


# ---------- layout ----------
st.title("🛡️ AI Scam Shield")
st.caption("Detect. Explain. Prevent.")

with st.sidebar:
    st.header("Settings")
    use_ai = st.toggle("Use AI explanation (Gemini)", value=ai_engine.ai_available(),
                       help="The rule engine always runs. AI only adds a plain-language explanation.")
    if use_ai and not ai_engine.ai_available():
        st.caption("No GEMINI_API_KEY found, so the rule-based explanation is used.")
    st.info("🔒 Privacy: phone numbers, emails and card/ID numbers are masked before anything is sent to AI. "
            "Submitted links are never opened.")

t1, t2, t3, t4, t5 = st.tabs(["📨 Message / Email", "🔗 Check URL", "🎁 Check Offer", "📊 Dashboard", "ℹ️ How it works"])
with t1:
    scan_tab("message", "Paste an SMS, WhatsApp message or email.", "Paste the suspicious message here...", 180, use_ai)
with t2:
    scan_tab("url", "Check a suspicious link without opening it.", "example.com/login", 0, use_ai)
with t3:
    scan_tab("offer", "Check a job offer, prize claim, discount or investment pitch.", "Paste the offer text here...", 180, use_ai)

with t4:
    hist = st.session_state["history"]
    if not hist:
        st.info("No scans yet. Run an analysis and your statistics will appear here.")
    else:
        df = pd.DataFrame(hist)
        m1, m2, m3 = st.columns(3)
        m1.metric("Scans", len(df))
        m2.metric("High / Critical", int(df["level"].isin(["High", "Critical"]).sum()))
        m3.metric("Average score", round(df["score"].mean(), 1))
        counts = df["level"].value_counts().reindex(LEVEL_ORDER, fill_value=0).reset_index()
        counts.columns = ["level", "count"]
        g1, g2 = st.columns(2)
        g1.plotly_chart(px.bar(counts, x="level", y="count", color="level", color_discrete_map=LEVEL_COLOR,
                               title="Risk level distribution"), width="stretch", key="bar_levels")
        g2.plotly_chart(px.pie(df, names="category", title="Detected categories", hole=0.4), width="stretch", key="pie_cats")
        st.dataframe(df, width="stretch", hide_index=True)
        st.download_button("Download history (CSV)", df.to_csv(index=False), file_name="scan_history.csv")
        if st.button("Clear history"):
            st.session_state["history"] = []
            st.rerun()

with t5:
    st.markdown("""
**Hybrid engine**
1. **Rule engine** finds weighted scam signals (urgency, fear, authority, greed, credential theft, payment pressure) and analyzes URLs statically.
2. **Risk engine** combines signals with diminishing returns plus bonuses for dangerous combinations, and outputs a 0-100 score.
3. **AI layer (Gemini)** explains the findings in plain language. It cannot override the rule verdict, treats scam text as untrusted data, and the app works fully without it.
4. **Safety advisor** gives category-specific steps and India reporting channels (1930, cybercrime.gov.in).

**Design principles:** evidence-based verdicts, links never opened, never says "safe", personal data masked before AI.

**Limitations:** pattern-based detection can miss new scams or flag unusual genuine messages. Always verify through official channels.
""")
