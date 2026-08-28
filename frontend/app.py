"""
frontend/app.py
─────────────────────────────────────────────────────────────────────────────
NetSentry — Secure Network Intelligence Dashboard (v3.2)
Author  : M.Rohail 043

CHANGES IN v3.2:
  ✔ Renamed: CyberShield → NetSentry
  ✔ Bug fix: START now requires a valid IP (auto-sniff without IP removed)
  ✔ Light / Dark theme toggle with full CSS variable system
  ✔ AI analyzer section label updated (removed hardcoded "GROK AI")
  ✔ Integration audit: all components verified end-to-end
  ✔ All Streamlit native elements properly themed (inputs, buttons, tables)
─────────────────────────────────────────────────────────────────────────────
"""

import sys
import os

# ── Streamlit Cloud path fix ──────────────────────────────────────────────────
# Locally: `streamlit run frontend/app.py` is run from the project root, so all
# imports (auth, backend, ai, utils...) resolve correctly.
# On Streamlit Cloud: the working directory is frontend/, so sibling packages
# like auth/, backend/, ai/ are not found.
# This line adds the project root (one level up from frontend/) to sys.path,
# making all imports work identically in both environments.
_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)
# ─────────────────────────────────────────────────────────────────────────────

import streamlit as st
import multiprocessing
import time
import re
import html as _html
import pandas as pd
from collections import Counter
try:
    from streamlit_autorefresh import st_autorefresh
except ImportError:
    st_autorefresh = None

from auth.database      import init_database, log_sniff_session, end_sniff_session
from auth.auth_manager  import register_user, login_user
from backend.sniffer    import start_sniffing
from reporting.report_generator import generate_text_report
from utils.logger       import get_session_packets
from utils.network_check import is_network_available, get_network_summary
from utils.input_validator import validate_ip_address, validate_capture_scope, sanitize_text_input
from realtime.event_store import fetch_events, fetch_incidents, session_metrics, update_incident_status

# ── Initialise DB on every startup ────────────────────────────────────────────
init_database()


# ══════════════════════════════════════════════════════════════════════════════
#  THEME SYSTEM
# ══════════════════════════════════════════════════════════════════════════════

# Complete color palette for both themes.
# Every HTML string uses c["key"] instead of hardcoded hex — one place to change.

_DARK = {
    # Backgrounds
    "bg":             "#030810",
    "bg_header":      "#020608",
    "bg_card":        "#040b12",
    "bg_panel":       "#060f18",
    "bg_input":       "#060f1a",
    "bg_btn":         "#001a0d",
    "bg_btn_hover":   "#003322",
    "bg_analysis":    "#050e18",
    "bg_error_box":   "#1a0008",
    "bg_sidebar":     "#040c14",
    # Accents
    "accent":         "#00ff99",
    "accent_80":      "#00ff9980",
    "accent_60":      "#00ff9960",
    "accent_30":      "#00ff9930",
    "accent_20":      "#00ff9920",
    "accent_18":      "#00ff9918",
    "accent_14":      "#00ff9914",
    "accent2":        "#00e5ff",
    "accent2_40":     "#00e5ff40",
    "accent2_25":     "#00e5ff25",
    "accent2_18":     "#00e5ff18",
    "accent3":        "#cc44ff",
    "accent3_18":     "#cc44ff18",
    # Text
    "text":           "#a0c8b0",
    "text_bright":    "#c0e8d0",
    "text_table":     "#7fffd4",
    "text_dim":       "#0a4035",
    "text_dimmer":    "#0a3020",
    "text_label":     "#0a3040",
    "text_footer":    "#0a2018",
    # Status
    "red":            "#ff3366",
    "red_60":         "#ff336660",
    "red_18":         "#ff336618",
    "warn":           "#ff9900",
    "online_color":   "#1a5040",
    "alerts_dim":     "#4a1020",
    # Misc
    "border":         "#00ff9920",
    "border_dim":     "#00ff9914",
    "gradient":       "linear-gradient(90deg,transparent,#00ff99,transparent)",
    "scrollbar":      "#00ff9930",
    # Streamlit widget overrides
    "w_input_bg":     "#060f1a",
    "w_input_text":   "#00e5ff",
    "w_input_border": "#00ff9930",
    "w_label":        "#00ff9980",
    "w_btn_bg":       "#001a0d",
    "w_btn_text":     "#00ff99",
    "w_btn_border":   "#00ff9960",
    "w_btn_hover_bg": "#003322",
    "w_select_bg":    "#060f1a",
    "w_select_text":  "#00e5ff",
    "w_table_bg":     "#040b12",
    "w_th_color":     "#00e5ff",
    "w_td_color":     "#7fffd4",
    # Fonts
    "font_mono":      "'Share Tech Mono', monospace",
    "font_heading":   "'Orbitron', sans-serif",
    "font_body":      "'Rajdhani', sans-serif",
}

_LIGHT = {
    # Backgrounds
    "bg":             "#f0f5f0",
    "bg_header":      "#ffffff",
    "bg_card":        "#ffffff",
    "bg_panel":       "#f4f8f4",
    "bg_input":       "#ffffff",
    "bg_btn":         "#e6f4ed",
    "bg_btn_hover":   "#c8e6d4",
    "bg_analysis":    "#f8fbf8",
    "bg_error_box":   "#fff0f3",
    "bg_sidebar":     "#edf5ef",
    # Accents
    "accent":         "#00804a",
    "accent_80":      "rgba(0,128,74,0.8)",
    "accent_60":      "rgba(0,128,74,0.6)",
    "accent_30":      "rgba(0,128,74,0.3)",
    "accent_20":      "rgba(0,128,74,0.2)",
    "accent_18":      "rgba(0,128,74,0.18)",
    "accent_14":      "rgba(0,128,74,0.12)",
    "accent2":        "#005fa3",
    "accent2_40":     "rgba(0,95,163,0.4)",
    "accent2_25":     "rgba(0,95,163,0.25)",
    "accent2_18":     "rgba(0,95,163,0.15)",
    "accent3":        "#6600aa",
    "accent3_18":     "rgba(102,0,170,0.15)",
    # Text
    "text":           "#1a2e1a",
    "text_bright":    "#0a1a0a",
    "text_table":     "#1a4030",
    "text_dim":       "#2d6e4e",
    "text_dimmer":    "#4a8c6a",
    "text_label":     "#1a4a38",
    "text_footer":    "#4a6a5a",
    # Status
    "red":            "#cc1133",
    "red_60":         "rgba(204,17,51,0.6)",
    "red_18":         "rgba(204,17,51,0.18)",
    "warn":           "#cc6600",
    "online_color":   "#0d4a2d",
    "alerts_dim":     "#7a2030",
    # Misc
    "border":         "rgba(0,128,74,0.2)",
    "border_dim":     "rgba(0,128,74,0.1)",
    "gradient":       "linear-gradient(90deg,transparent,#00804a,transparent)",
    "scrollbar":      "rgba(0,128,74,0.3)",
    # Streamlit widget overrides
    "w_input_bg":     "#ffffff",
    "w_input_text":   "#1a2e1a",
    "w_input_border": "rgba(0,128,74,0.3)",
    "w_label":        "#00804a",
    "w_btn_bg":       "#e6f4ed",
    "w_btn_text":     "#00804a",
    "w_btn_border":   "rgba(0,128,74,0.5)",
    "w_btn_hover_bg": "#c8e6d4",
    "w_select_bg":    "#ffffff",
    "w_select_text":  "#1a2e1a",
    "w_table_bg":     "#f8fbf8",
    "w_th_color":     "#005fa3",
    "w_td_color":     "#1a4030",
    # Fonts
    "font_mono":      "'Share Tech Mono', monospace",
    "font_heading":   "'Orbitron', sans-serif",
    "font_body":      "'Rajdhani', sans-serif",
}


def _c() -> dict:
    """Return the active color palette based on current theme session state."""
    return _DARK if st.session_state.get("theme", "dark") == "dark" else _LIGHT


def _theme_css(c: dict) -> str:
    """Generate full CSS for the active theme — Streamlit natives + custom elements."""
    return f"""
<style>
@import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Orbitron:wght@400;700;900&family=Rajdhani:wght@400;500;600&display=swap');

html, body, [class*="css"], .stApp {{
    background-color: {c["bg"]} !important;
    color: {c["text"]} !important;
    font-family: {c["font_body"]} !important;
}}
.main .block-container {{ padding-top: 1.5rem !important; max-width: 1000px !important; }}
[data-testid="stSidebar"] {{ background: {c["bg_sidebar"]} !important; }}

/* ── Text inputs ── */
.stTextInput > div > div > input {{
    background: {c["w_input_bg"]} !important;
    color: {c["w_input_text"]} !important;
    border: 1px solid {c["w_input_border"]} !important;
    font-family: {c["font_mono"]} !important;
    font-size: 13px !important;
}}
.stTextInput > label {{
    color: {c["w_label"]} !important;
    font-family: {c["font_mono"]} !important;
    font-size: 11px !important;
    letter-spacing: 2px !important;
}}

/* ── Buttons ── */
.stButton > button {{
    background: {c["w_btn_bg"]} !important;
    color: {c["w_btn_text"]} !important;
    border: 1px solid {c["w_btn_border"]} !important;
    font-family: {c["font_mono"]} !important;
    font-size: 12px !important;
    letter-spacing: 2px !important;
    width: 100% !important;
    padding: 10px !important;
}}
.stButton > button:hover {{
    background: {c["w_btn_hover_bg"]} !important;
    border-color: {c["accent"]} !important;
}}

/* ── Selectbox ── */
.stSelectbox > div > div {{
    background: {c["w_select_bg"]} !important;
    border: 1px solid {c["w_input_border"]} !important;
    color: {c["w_select_text"]} !important;
    font-family: {c["font_mono"]} !important;
}}
.stSelectbox label {{
    color: {c["w_label"]} !important;
    font-family: {c["font_mono"]} !important;
    font-size: 11px !important;
    letter-spacing: 2px !important;
}}

/* ── Tables ── */
div[data-testid="stTable"] table {{
    background: {c["w_table_bg"]} !important;
    font-family: {c["font_mono"]} !important;
    font-size: 11px !important;
    width: 100% !important;
}}
div[data-testid="stTable"] th {{
    color: {c["w_th_color"]} !important;
    font-size: 10px !important;
    padding: 8px !important;
    background: {c["bg_panel"]} !important;
}}
div[data-testid="stTable"] td {{
    color: {c["w_td_color"]} !important;
    padding: 7px 10px !important;
    border-color: {c["accent_14"]} !important;
}}

/* ── Progress bars ── */
.stProgress > div > div > div {{
    background: {c["accent"]} !important;
}}

/* ── Info/Warning/Error boxes ── */
.stAlert {{ font-family: {c["font_mono"]} !important; font-size: 12px !important; }}

/* ── Scrollbar ── */
::-webkit-scrollbar {{ width: 4px; }}
::-webkit-scrollbar-thumb {{ background: {c["scrollbar"]}; }}
::-webkit-scrollbar-track {{ background: transparent; }}

/* ── Download button ── */
[data-testid="stDownloadButton"] > button {{
    background: {c["w_btn_bg"]} !important;
    color: {c["accent"]} !important;
    border: 1px solid {c["accent_30"]} !important;
}}
</style>
"""


# ══════════════════════════════════════════════════════════════════════════════
#  PAGE CONFIG  (must be first Streamlit call)
# ══════════════════════════════════════════════════════════════════════════════

st.set_page_config(
    page_title="NetSentry | M.Rohail 043",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)


# ══════════════════════════════════════════════════════════════════════════════
#  SESSION STATE INIT
# ══════════════════════════════════════════════════════════════════════════════

def _init():
    defaults = {
        "logged_in":        False,
        "user":             None,
        "page":             "login",    # login | register | dashboard
        "sniffer_process":  None,
        "stop_event":       None,
        "sniff_session_id": None,
        "target_ip":        "",
        "capture_scope":    "",
        "interface":        "",
        "proto_choice":     "5",
        "login_attempts":   0,
        "last_pdf_path":    "",
        "theme":            "dark",     # dark | light
        "ai_analysis":      None,       # Persists last AI analysis result across reruns
        "analyzed_alert":   "",         # Which alert was last analyzed
    }
    for k, v in defaults.items():
        if k not in st.session_state:
            st.session_state[k] = v

_init()

# Inject theme CSS immediately after session state is ready
st.markdown(_theme_css(_c()), unsafe_allow_html=True)


# ══════════════════════════════════════════════════════════════════════════════
#  HELPERS
# ══════════════════════════════════════════════════════════════════════════════

def _is_running() -> bool:
    p = st.session_state.sniffer_process
    return p is not None and p.is_alive()


def _parse_packets(lines: list) -> dict:
    proto_counts = Counter()
    src_ips      = Counter()
    rows         = []
    alerts       = []

    for line in lines:
        ts_m = re.search(r"\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\]", line)
        ts   = ts_m.group(1)[-8:] if ts_m else "—"

        if "[!!!]" in line:
            alerts.append(line)
            rows.append({"TIME": ts, "PROTO": "⚠ ALERT", "SRC": "—", "DST": "—",
                          "DETAIL": line[line.find("[!!!]"):]})
            continue
        if "[INFO]" in line or "[ERROR]" in line:
            continue

        body   = line.split("]", 1)[-1].strip()
        proto  = "OTHER"
        src    = "—"
        dst    = "—"
        detail = body

        for p in ["TCP", "UDP", "ICMP", "OTHER"]:
            if body.startswith(p + ":"):
                proto = p
                try:
                    rest  = body[len(p)+2:].strip()
                    parts = rest.split(" -> ")
                    src   = parts[0].strip()
                    dd    = parts[1].split(" | ")
                    dst   = dd[0].strip()
                    detail = " | ".join(dd[1:])
                except (IndexError, Exception):
                    pass
                break

        proto_counts[proto] += 1
        if src != "—":
            src_ips[src] += 1

        rows.append({"TIME": ts, "PROTO": proto, "SRC": src, "DST": dst, "DETAIL": detail})

    return {
        "total":        len(lines),
        "alerts":       alerts,
        "proto_counts": proto_counts,
        "src_ips":      src_ips,
        "rows":         rows[-20:],
    }


def _header_html(title: str, subtitle: str = ""):
    c = _c()
    sub_html = (
        f'<div style="font-size:11px;color:{c["text_dimmer"]};font-family:{c["font_mono"]};margin-top:4px;">'
        f"{subtitle}</div>"
    ) if subtitle else ""
    st.markdown(f"""
    <div style="text-align:center;padding:30px 0 10px;">
        <div style="font-family:{c['font_heading']};font-size:32px;font-weight:900;
                    color:{c['accent']};letter-spacing:6px;">
            NET<span style="color:{c['accent2']};">SENTRY</span>
        </div>
        <div style="font-family:{c['font_mono']};font-size:10px;
                    color:{c['text_dim']};letter-spacing:4px;margin-top:6px;">
            DEVELOPED BY M.ROHAIL 043 &nbsp;&bull;&nbsp; NETWORK INTELLIGENCE PLATFORM v3.2
        </div>
        <div style="font-family:{c['font_mono']};font-size:13px;
                    color:{c['accent_60']};margin-top:14px;letter-spacing:3px;">{title}</div>
        {sub_html}
    </div>
    <div style="height:2px;background:{c['gradient']};margin:10px 0 24px;"></div>
    """.strip(), unsafe_allow_html=True)


# ══════════════════════════════════════════════════════════════════════════════
#  PAGE 1 — LOGIN
# ══════════════════════════════════════════════════════════════════════════════

def show_login():
    c = _c()
    _header_html("[ SECURE ACCESS ]", "Enter credentials to access the dashboard")

    col = st.columns([1, 2, 1])[1]
    with col:
        st.markdown(f"""
        <div style="background:{c['bg_card']};border:1px solid {c['accent_20']};
                    border-radius:10px;padding:28px;">
        """.strip(), unsafe_allow_html=True)

        username = st.text_input("USERNAME", placeholder="your_username", key="login_user")
        password = st.text_input("PASSWORD", placeholder="••••••••", type="password", key="login_pass")

        st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)

        if st.button("SIGN IN  →", key="btn_login"):
            clean_user = sanitize_text_input(username, max_length=20)
            success, message, user_data = login_user(clean_user, password)
            if success:
                st.session_state.logged_in = True
                st.session_state.user      = user_data
                st.session_state.page      = "dashboard"
                st.success(message)
                time.sleep(0.8)
                st.rerun()
            else:
                st.error(message)

        st.markdown("<div style='height:12px'></div>", unsafe_allow_html=True)
        st.markdown(f"""
        <div style="text-align:center;font-family:{c['font_mono']};
                    font-size:10px;color:{c['text_dimmer']};">
            No account yet?
        </div>
        """.strip(), unsafe_allow_html=True)

        if st.button("CREATE ACCOUNT", key="btn_go_register"):
            st.session_state.page = "register"
            st.rerun()

        st.markdown("</div>", unsafe_allow_html=True)


# ══════════════════════════════════════════════════════════════════════════════
#  PAGE 2 — REGISTER
# ══════════════════════════════════════════════════════════════════════════════

def show_register():
    c = _c()
    _header_html("[ CREATE ACCOUNT ]", "Fill in details to register")

    col = st.columns([1, 2, 1])[1]
    with col:
        st.markdown(f"""
        <div style="background:{c['bg_card']};border:1px solid {c['accent_20']};
                    border-radius:10px;padding:28px;">
        """.strip(), unsafe_allow_html=True)

        username = st.text_input("USERNAME", placeholder="3–20 chars, letters/numbers/_", key="reg_user")
        email    = st.text_input("EMAIL",    placeholder="you@example.com",               key="reg_email")
        password = st.text_input("PASSWORD", placeholder="Min 8 chars, upper+lower+num+symbol",
                                  type="password", key="reg_pass")
        confirm  = st.text_input("CONFIRM PASSWORD", placeholder="Re-enter password",
                                  type="password", key="reg_confirm")

        # Live password strength meter
        if password:
            checks   = [
                len(password) >= 8,
                bool(re.search(r'[A-Z]', password)),
                bool(re.search(r'[a-z]', password)),
                bool(re.search(r'\d',    password)),
                bool(re.search(r'[!@#$%^&*(),.?":{}|<>_\-]', password)),
            ]
            strength = sum(checks)
            colors   = ["#ff3366", "#ff6633", "#ff9900", "#99cc00", c["accent"]]
            labels   = ["Very Weak", "Weak", "Fair", "Strong", "Very Strong"]
            clr      = colors[strength - 1] if strength > 0 else "#ff3366"
            lbl      = labels[strength - 1] if strength > 0 else "Very Weak"
            bars     = "".join(
                f'<div style="flex:1;height:4px;border-radius:2px;'
                f'background:{clr if i < strength else c["accent_14"]};"></div>'
                for i in range(5)
            )
            st.markdown(f"""
            <div style="margin:6px 0;">
                <div style="display:flex;gap:4px;margin-bottom:3px;">{bars}</div>
                <div style="font-family:{c['font_mono']};font-size:9px;color:{clr};">{lbl}</div>
            </div>
            """.strip(), unsafe_allow_html=True)

        st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)

        if st.button("REGISTER  →", key="btn_register"):
            if password != confirm:
                st.error("Passwords do not match.")
            else:
                clean_user  = sanitize_text_input(username, max_length=20)
                clean_email = sanitize_text_input(email,    max_length=100)
                success, message = register_user(clean_user, clean_email, password)
                if success:
                    st.success(message)
                    time.sleep(1.2)
                    st.session_state.page = "login"
                    st.rerun()
                else:
                    st.error(message)

        st.markdown("<div style='height:10px'></div>", unsafe_allow_html=True)
        if st.button("BACK TO LOGIN", key="btn_back"):
            st.session_state.page = "login"
            st.rerun()

        st.markdown("</div>", unsafe_allow_html=True)

    st.markdown(f"""
    <div style="text-align:center;font-family:{c['font_mono']};font-size:9px;
                color:{c['text_dimmer']};margin-top:12px;line-height:1.8;">
        Password requirements: 8+ characters &bull; Uppercase &bull;
        Lowercase &bull; Number &bull; Special character (!@#$%...)
    </div>
    """.strip(), unsafe_allow_html=True)


# ══════════════════════════════════════════════════════════════════════════════
#  PAGE 3 — DASHBOARD
# ══════════════════════════════════════════════════════════════════════════════

def show_dashboard():
    c    = _c()
    user = st.session_state.user

    # ── Mid-session disconnect detection ─────────────────────────────────────
    if _is_running() and not is_network_available():
        st.session_state.sniffer_process.terminate()
        st.session_state.sniffer_process = None

    net         = get_network_summary()
    net_ok      = net["available"]
    is_sniffing = _is_running()
    if is_sniffing and st_autorefresh:
        st_autorefresh(interval=1000, key="netsentry_realtime_refresh")

    # ── System status indicator ───────────────────────────────────────────────
    if not net_ok:
        sys_color, sys_label = c["red"], "DISCONNECTED"
    elif is_sniffing:
        sys_color, sys_label = c["accent"], "MONITORING"
    else:
        sys_color, sys_label = c["online_color"], "ONLINE"

    # ── Theme toggle label ────────────────────────────────────────────────────
    theme_icon  = "☀ LIGHT" if st.session_state.theme == "dark" else "🌙 DARK"

    # ── Top header bar ────────────────────────────────────────────────────────
    st.markdown(f"""
    <div style="background:{c['bg_header']};border:1px solid {c['accent_20']};
                border-radius:8px;padding:14px 24px;margin-bottom:12px;
                display:flex;align-items:center;box-shadow:0 2px 8px {c['accent_14']};">
        <div>
            <div style="font-family:{c['font_heading']};font-size:22px;font-weight:900;
                        color:{c['accent']};letter-spacing:5px;">
                NET<span style="color:{c['accent2']};">SENTRY</span>
                <span style="font-size:11px;color:{c['text_dim']};letter-spacing:2px;">v3.2</span>
            </div>
            <div style="font-family:{c['font_mono']};font-size:9px;
                        color:{c['text_dimmer']};letter-spacing:3px;margin-top:3px;">
                DEVELOPED BY M.ROHAIL 043
            </div>
        </div>
        <div style="margin-left:auto;text-align:right;">
            <div style="font-family:{c['font_mono']};font-size:9px;color:{c['text_label']};">
                LOGGED IN AS
            </div>
            <div style="font-family:{c['font_heading']};font-size:13px;
                        color:{c['accent2']};letter-spacing:2px;">
                {user['username'].upper()}
            </div>
            <div style="font-family:{c['font_heading']};font-size:12px;
                        color:{sys_color};letter-spacing:2px;">
                &#9679; {sys_label}
            </div>
        </div>
    </div>
    """.strip(), unsafe_allow_html=True)

    # ── Theme toggle + Logout on same row ────────────────────────────────────
    hdr_col1, hdr_col2, hdr_col3 = st.columns([5, 1, 1])
    with hdr_col2:
        if st.button(theme_icon, key="btn_theme"):
            st.session_state.theme = "light" if st.session_state.theme == "dark" else "dark"
            st.rerun()
    with hdr_col3:
        if st.button("LOGOUT", key="btn_logout"):
            if st.session_state.sniffer_process:
                st.session_state.sniffer_process.terminate()
            for key in list(st.session_state.keys()):
                del st.session_state[key]
            st.rerun()

    # ── Network disconnected warning ──────────────────────────────────────────
    if not net_ok:
        st.markdown(f"""
        <div style="background:{c['bg_error_box']};border:2px solid {c['red_60']};
                    border-radius:8px;padding:16px;text-align:center;margin-bottom:12px;">
            <div style="font-family:{c['font_heading']};font-size:16px;
                        color:{c['red']};letter-spacing:3px;">
                &#9888; NETWORK DISCONNECTED
            </div>
            <div style="font-family:{c['font_mono']};font-size:10px;
                        color:{c['red_60']};margin-top:6px;">
                Connect to a network to begin packet capture.
            </div>
        </div>
        """.strip(), unsafe_allow_html=True)

    # ════════════════════════════════════════════════════════════════════════
    #  CONTROL PANEL
    # ════════════════════════════════════════════════════════════════════════

    st.markdown(f"""
    <div style="font-family:{c['font_mono']};font-size:9px;
                color:{c['accent_60']};letter-spacing:4px;margin-bottom:8px;">
        // CONTROL PANEL
    </div>
    """.strip(), unsafe_allow_html=True)

    ctrl_cols = st.columns([2, 1, 1, 1])

    with ctrl_cols[0]:
        scope_input = st.text_input(
            "CAPTURE SCOPE  [optional host or CIDR]",
            placeholder="e.g. 192.168.1.0/24, 8.8.8.8, or blank for interface traffic",
            key="ip_field",
            value=st.session_state.capture_scope or st.session_state.target_ip,
        )
        scope_ok, clean_scope, scope_error = validate_capture_scope(scope_input)
        if scope_ok:
            st.caption("✓ Authorized scope: " + (clean_scope or "all traffic on selected interface"))
        elif scope_input:
            st.error(scope_error)

    with ctrl_cols[1]:
        proto = st.selectbox(
            "PROTOCOL FILTER", options=["5", "1", "2", "3", "4"],
            format_func=lambda x: {"5": "ALL", "1": "TCP", "2": "UDP", "3": "ICMP", "4": "HTTP/S"}[x],
            key="proto_select",
        )

    with ctrl_cols[2]:
        interfaces = get_network_summary().get("interfaces", [])
        iface_options = interfaces or ["auto"]
        selected_iface = st.selectbox("INTERFACE", iface_options, key="iface_select")

        if st.button("▶ START", key="btn_start"):
            if not net_ok:
                st.error("NO NETWORK — Connect to a network first.")
            elif is_sniffing:
                st.warning("Sniffer is already running. Stop it first.")
            elif not scope_ok:
                st.error("Fix the capture scope before starting.")
            else:
                st.session_state.target_ip = clean_scope
                st.session_state.capture_scope = clean_scope
                st.session_state.interface = "" if selected_iface == "auto" else selected_iface
                st.session_state.proto_choice = proto
                session_id = log_sniff_session(user_id=user["id"], target_ip=clean_scope, filter_proto=proto)
                st.session_state.sniff_session_id = session_id
                stop_event = multiprocessing.Event()
                st.session_state.stop_event = stop_event
                p = multiprocessing.Process(
                    target=start_sniffing,
                    args=(proto, clean_scope, session_id, stop_event, st.session_state.interface or None),
                    daemon=True,
                )
                p.start()
                st.session_state.sniffer_process = p
                st.rerun()

    with ctrl_cols[3]:
        st.markdown("<div style='height:28px'></div>", unsafe_allow_html=True)

        if st.button("■ STOP", key="btn_stop"):
            if st.session_state.sniffer_process:
                if st.session_state.stop_event:
                    st.session_state.stop_event.set()
                st.session_state.sniffer_process.join(timeout=3)
                if st.session_state.sniffer_process.is_alive():
                    st.session_state.sniffer_process.terminate()
                st.session_state.sniffer_process = None
                if st.session_state.sniff_session_id:
                    metrics = session_metrics(st.session_state.sniff_session_id)
                    end_sniff_session(st.session_state.sniff_session_id, metrics["packets"], metrics["incidents"])
                generate_text_report()
                st.rerun()
            else:
                st.info("No active session to stop.")

    st.markdown(f"<div style='height:2px;background:{c['border_dim']};margin:10px 0;'></div>",
                unsafe_allow_html=True)

    # ════════════════════════════════════════════════════════════════════════
    #  LIVE DATA AREA
    # ════════════════════════════════════════════════════════════════════════

    session_id = st.session_state.get("sniff_session_id") or 0
    events = fetch_events(session_id, limit=250) if session_id else []
    incidents = fetch_incidents(session_id, limit=100) if session_id else []
    metrics = session_metrics(session_id) if session_id else {"packets": 0, "bytes": 0, "protocols": {}, "sources": {}, "incidents": 0, "open_incidents": 0, "severity": {}}
    data = {"total": metrics["packets"], "alerts": [item["message"] for item in incidents], "proto_counts": Counter(metrics["protocols"]), "src_ips": Counter(metrics["sources"]), "rows": events[-25:]}
    alert_col = c["red"] if metrics["open_incidents"] else c["accent"]
    target_display = st.session_state.capture_scope or "ALL INTERFACE TRAFFIC"

    st.markdown(f"""
    <div style="display:grid;grid-template-columns:repeat(5,1fr);gap:8px;margin-bottom:14px;">
      <div class="metric"><b style="color:{c['accent']};font-size:22px;">{metrics['packets']}</b><small>PACKETS</small></div>
      <div class="metric"><b style="color:{alert_col};font-size:22px;">{metrics['open_incidents']}</b><small>OPEN INCIDENTS</small></div>
      <div class="metric"><b style="color:{c['accent3']};font-size:22px;">{len(metrics['sources'])}</b><small>TOP HOSTS</small></div>
      <div class="metric"><b style="color:{c['accent2']};font-size:16px;">{metrics['bytes']}</b><small>BYTES</small></div>
      <div class="metric"><b style="color:{c['accent2']};font-size:12px;">{target_display}</b><small>SCOPE</small></div>
    </div>
    """.strip(), unsafe_allow_html=True)

    st.markdown(f'<span style="color:{c["accent2"]};font-family:{c["font_mono"]};font-size:11px;letter-spacing:2px;">RECENT REAL-TIME EVENTS</span>', unsafe_allow_html=True)
    if events:
        event_rows = [{"TIME": e["timestamp"].replace("T", " ")[:19], "TYPE": e["event_type"].upper(), "PROTO": e["protocol"], "SOURCE": e["src_ip"], "DESTINATION": e["dst_ip"], "SEVERITY": e["severity"].upper(), "DETAIL": e["message"]} for e in reversed(events[-25:])]
        st.dataframe(pd.DataFrame(event_rows), use_container_width=True, hide_index=True)
    else:
        st.info("Realtime sensor is ready. Start capture to receive structured events.")

    p1, p2 = st.columns(2)
    with p1:
        st.markdown("**TOP SOURCE HOSTS**")
        for ip_addr, cnt in metrics["sources"].items():
            st.write(f"`{ip_addr}` — {cnt} packets")
    with p2:
        st.markdown("**PROTOCOL BREAKDOWN**")
        st.bar_chart(pd.DataFrame({"packets": metrics["protocols"]}))

    if incidents:
        st.markdown("---")
        st.markdown(f'**INCIDENT CENTER — {len(incidents)} correlated incidents**')
        for incident in incidents[:20]:
            sev = incident["severity"].upper()
            label = f"[{sev}] {incident['rule_id']} · {incident['src_ip']} → {incident['dst_ip']} · {incident['occurrence_count']} occurrence(s)"
            with st.expander(label, expanded=incident["status"] == "open"):
                st.write(incident["message"])
                st.caption(f"First seen: {incident['first_seen']} | Last seen: {incident['last_seen']} | Status: {incident['status']}")
                status = st.selectbox("STATUS", ["open", "acknowledged", "resolved", "suppressed"], index=["open", "acknowledged", "resolved", "suppressed"].index(incident["status"]), key=f"status_{incident['id']}")
                if st.button("UPDATE INCIDENT", key=f"update_{incident['id']}"):
                    update_incident_status(incident["id"], status, user.get("id"))
                    st.rerun()

    # ════════════════════════════════════════════════════════════════════════════
    #  AI THREAT REPORT GENERATOR  — always visible, results persist via session
    # ════════════════════════════════════════════════════════════════════════════

    st.markdown(f"""
    <div style="height:2px;background:{c['gradient']};margin:22px 0 16px;"></div>
    """.strip(), unsafe_allow_html=True)

    provider_name = os.environ.get("AI_PROVIDER_NAME", "OpenRouter")

    # ── Section header card ───────────────────────────────────────────────────
    st.markdown(f"""
    <div style="background:{c['bg_card']};border:1px solid {c['accent2_25']};
                border-radius:10px;padding:18px 22px;margin-bottom:16px;
                box-shadow:0 2px 8px {c['accent_14']};">
        <div style="display:flex;align-items:center;gap:12px;margin-bottom:8px;">
            <div style="font-family:{c['font_heading']};font-size:15px;font-weight:700;
                        color:{c['accent2']};letter-spacing:4px;">
                🤖 AI THREAT REPORT GENERATOR
            </div>
            <div style="font-family:{c['font_mono']};font-size:9px;color:{c['text_dim']};
                        background:{c['bg_panel']};padding:3px 10px;border-radius:12px;
                        border:1px solid {c['accent2_18']};">
                {provider_name.upper()}
            </div>
        </div>
        <div style="font-family:{c['font_mono']};font-size:9px;color:{c['text_dimmer']};
                    letter-spacing:1px;">
            Select any detected threat → Generate AI analysis → Download formal PDF security report
        </div>
    </div>
    """.strip(), unsafe_allow_html=True)

    # ── Alert selector + Generate button ─────────────────────────────────────
    all_alerts = data["alerts"]   # comes from session log — persists after sniffer stops

    if not all_alerts:
        # No alerts in this session yet
        st.markdown(f"""
        <div style="background:{c['bg_panel']};border:1px solid {c['accent_14']};
                    border-radius:8px;padding:24px;text-align:center;margin-bottom:10px;">
            <div style="font-size:32px;margin-bottom:10px;">🛡️</div>
            <div style="font-family:{c['font_mono']};font-size:11px;letter-spacing:3px;
                        color:{c['text_dim']};margin-bottom:8px;">
                NO THREATS DETECTED IN CURRENT SESSION
            </div>
            <div style="font-family:{c['font_mono']};font-size:9px;color:{c['text_dimmer']};">
                Enter a target IP, press ▶ START, and any security alerts will appear
                here for AI analysis and formal report generation.
            </div>
        </div>
        """.strip(), unsafe_allow_html=True)

    else:
        # Show alert selector and generate button
        sel_col, btn_col = st.columns([3, 1])

        with sel_col:
            selected_alert = st.selectbox(
                "SELECT THREAT TO ANALYZE",
                options=all_alerts,
                format_func=lambda x: (x[:100] + "…") if len(x) > 100 else x,
                key="ai_alert_selector",
            )

        with btn_col:
            st.markdown("<div style='height:28px'></div>", unsafe_allow_html=True)
            gen_clicked = st.button("🤖 GENERATE REPORT", key="btn_gen_report")

        # ── Previously generated PDF download (always shows if a PDF exists) ──
        if st.session_state.last_pdf_path and os.path.exists(st.session_state.last_pdf_path):
            with open(st.session_state.last_pdf_path, "rb") as _pdf_f:
                _pdf_bytes = _pdf_f.read()
            st.download_button(
                label="📥 DOWNLOAD LAST PDF REPORT",
                data=_pdf_bytes,
                file_name=os.path.basename(st.session_state.last_pdf_path),
                mime="application/pdf",
                key="btn_dl_last_report",
            )

        # ── Generate: run AI analysis when button is clicked ──────────────────
        if gen_clicked and selected_alert:
            # Clear stale result when user analyzes a different alert
            if selected_alert != st.session_state.analyzed_alert:
                st.session_state.ai_analysis = None

            with st.spinner(f"🔍 {provider_name} is analyzing the threat — please wait…"):
                from ai.ai_provider   import analyze_threat
                from reporting.pdf_report import generate_pdf_report

                analysis = analyze_threat(selected_alert)

            if analysis["success"]:
                # Generate PDF immediately after successful analysis
                pdf_path = generate_pdf_report(
                    analysis=analysis,
                    username=user.get("username", "User"),
                )
                if pdf_path:
                    st.session_state.last_pdf_path = pdf_path

                # Persist in session state — survives Streamlit reruns
                st.session_state.ai_analysis    = analysis
                st.session_state.analyzed_alert = selected_alert
                st.success("✅ Analysis complete — report generated. Scroll down to view.")
                st.rerun()
            else:
                err = analysis.get("error", "Unknown error")
                st.error(f"⚠ AI Analysis failed: {err}")
                # Contextual tips for the most common errors
                if "401" in err or "api key" in err.lower() or "invalid" in err.lower():
                    st.info("💡 Check your AI_API_KEY in the .env file. "
                            "Get a free key at openrouter.ai")
                elif "429" in err or "quota" in err.lower() or "rate" in err.lower():
                    st.info("💡 API quota reached. Try switching to a different model "
                            "or provider in .env (e.g. meta-llama/llama-3.3-70b-instruct:free)")
                elif "timeout" in err.lower() or "connect" in err.lower():
                    st.info("💡 Connection issue. Check internet and AI_API_URL in .env.")

        # ── Display stored analysis (persisted across all page reruns) ─────────
        stored = st.session_state.get("ai_analysis")
        if stored and stored.get("success"):
            sev       = stored.get("severity", "MEDIUM")
            sev_emoji = {"HIGH": "🔴", "MEDIUM": "🟡", "LOW": "🟢"}.get(sev, "🟡")
            sev_color = {
                "HIGH":   c["red"],
                "MEDIUM": c["warn"],
                "LOW":    c["accent"],
            }.get(sev, c["warn"])

            # ── HTML-escape ALL AI content (prevents broken HTML from special chars) ──
            threat_name_h  = _html.escape(str(stored.get("threat_name",  "Unknown Threat"))).upper()
            simple_exp_h   = _html.escape(str(stored.get("simple_explain", "")))
            what_hap_h     = _html.escape(str(stored.get("what_happened",  "")))
            danger_h       = _html.escape(str(stored.get("danger_level",   "")))
            tech_h         = _html.escape(str(stored.get("technical_note", "")))
            raw_alert_h    = _html.escape(str(stored.get("raw_alert",      "—")))
            provider_h     = _html.escape(str(stored.get("provider_name",  "—")))
            analyzed_at_h  = _html.escape(str(stored.get("analyzed_at",    "—")))

            # ── Safety steps (each step escaped individually) ─────────────────
            steps_html = ""
            for step in stored.get("safety_steps", []):
                step_h = _html.escape(str(step))
                steps_html += (
                    f'<div style="font-family:{c["font_body"]};font-size:13px;'
                    f'color:{c["text_bright"]};margin-bottom:6px;'
                    f'padding:5px 0 5px 4px;'
                    f'border-bottom:1px solid {c["accent_14"]};">'
                    f'<span style="color:{c["accent"]};margin-right:8px;">&#10003;</span>'
                    f'{step_h}</div>'
                )

            # ── Danger assessment block (conditional) ─────────────────────────
            danger_block = ""
            if danger_h:
                danger_block = (
                    f'<div style="font-family:{c["font_mono"]};font-size:9px;'
                    f'letter-spacing:2px;color:{sev_color};margin:14px 0 6px;">'
                    f'⚠ DANGER ASSESSMENT</div>'
                    f'<div style="font-family:{c["font_body"]};font-size:13px;'
                    f'color:{c["text"]};padding:10px 14px;background:{c["bg_panel"]};'
                    f'border-left:3px solid {sev_color};'
                    f'border-radius:0 6px 6px 0;margin-bottom:14px;line-height:1.6;">'
                    f'{danger_h}</div>'
                )

            # ── Technical note block (conditional) ────────────────────────────
            tech_block = ""
            if tech_h:
                tech_block = (
                    f'<div style="font-family:{c["font_mono"]};font-size:9px;'
                    f'letter-spacing:2px;color:{c["accent2"]};margin:14px 0 6px;">'
                    f'⚙ TECHNICAL NOTE</div>'
                    f'<div style="font-family:{c["font_mono"]};font-size:10px;'
                    f'color:{c["text_dimmer"]};padding:10px;background:{c["bg_panel"]};'
                    f'border-radius:4px;border:1px solid {c["accent2_18"]};">'
                    f'{tech_h}</div>'
                )

            # ── Assemble full card via string concatenation ────────────────────
            # WHY: triple-quoted f-strings inside indented code preserve leading
            # whitespace, causing Streamlit's markdown parser to see indented
            # blocks and render them as escaped text rather than HTML.
            # String concatenation produces a flat string with no stray indentation.
            card = (
                f'<div style="background:{c["bg_analysis"]};'
                f'border:2px solid {sev_color}50;'
                f'border-radius:10px;padding:22px;margin-top:16px;">'

                f'<div style="display:flex;align-items:flex-start;'
                f'justify-content:space-between;'
                f'border-bottom:1px solid {c["accent_14"]};'
                f'padding-bottom:14px;margin-bottom:16px;">'
                f'<div>'
                f'<div style="font-family:{c["font_heading"]};font-size:16px;'
                f'color:{sev_color};letter-spacing:3px;margin-bottom:6px;">'
                f'{sev_emoji}&nbsp; {threat_name_h}</div>'
                f'<div style="font-family:{c["font_mono"]};font-size:9px;'
                f'color:{c["text_dim"]};letter-spacing:1px;">'
                f'SEVERITY:&nbsp;<b style="color:{sev_color};">{sev}</b>'
                f'&nbsp;&nbsp;|&nbsp;&nbsp;ANALYZED:&nbsp;{analyzed_at_h}'
                f'&nbsp;&nbsp;|&nbsp;&nbsp;ENGINE:&nbsp;{provider_h} + NetSentry'
                f'</div></div>'
                f'<div style="font-size:40px;opacity:0.85;">{sev_emoji}</div>'
                f'</div>'

                f'<div style="font-family:{c["font_mono"]};font-size:9px;'
                f'letter-spacing:2px;color:{c["accent2"]};margin-bottom:8px;">'
                f'📋 WHAT HAPPENED</div>'
                f'<div style="font-family:{c["font_body"]};font-size:15px;'
                f'font-weight:600;color:{c["text_bright"]};'
                f'margin-bottom:8px;line-height:1.5;">{simple_exp_h}</div>'
                f'<div style="font-family:{c["font_body"]};font-size:13px;'
                f'color:{c["text"]};margin-bottom:14px;line-height:1.7;">'
                f'{what_hap_h}</div>'

                f'{danger_block}'

                f'<div style="font-family:{c["font_mono"]};font-size:9px;'
                f'letter-spacing:2px;color:{c["accent"]};margin-bottom:10px;">'
                f'🛡 RECOMMENDED SAFETY STEPS</div>'
                f'<div style="background:{c["bg_panel"]};border-radius:6px;'
                f'padding:14px 18px;margin-bottom:14px;">{steps_html}</div>'

                f'{tech_block}'

                f'<div style="font-family:{c["font_mono"]};font-size:9px;'
                f'color:{c["text_dimmer"]};margin-top:14px;padding:10px;'
                f'background:{c["bg_card"]};border-radius:4px;'
                f'border:1px solid {c["accent_14"]};word-break:break-all;">'
                f'<span style="color:{c["accent2"]};">RAW ALERT:</span> '
                f'{raw_alert_h}</div>'

                f'</div>'
            )
            st.markdown(card, unsafe_allow_html=True)

            # ── PDF download ──────────────────────────────────────────────────
            st.markdown("<div style='height:10px'></div>", unsafe_allow_html=True)
            if st.session_state.last_pdf_path and os.path.exists(st.session_state.last_pdf_path):
                with open(st.session_state.last_pdf_path, "rb") as _f:
                    _final_bytes = _f.read()
                st.download_button(
                    label="📥  DOWNLOAD FORMAL PDF REPORT",
                    data=_final_bytes,
                    file_name=os.path.basename(st.session_state.last_pdf_path),
                    mime="application/pdf",
                    key="btn_dl_final_report",
                )

    # ── Footer ────────────────────────────────────────────────────────────────
    st.markdown(f"""
    <div style="text-align:center;font-family:{c['font_mono']};
                font-size:8px;color:{c['text_footer']};margin-top:16px;letter-spacing:2px;">
        NETSENTRY v3.2 &copy; 2025 M.ROHAIL 043
        &nbsp;&bull;&nbsp; data/reports/summary_report.txt
    </div>
    """.strip(), unsafe_allow_html=True)

    # ════════════════════════════════════════════════════════════════════════
    #  LIVE REFRESH LOOP
    # ════════════════════════════════════════════════════════════════════════

    if is_sniffing:
        st.caption("LIVE SENSOR ACTIVE — structured events refresh every second")
    elif not events:
        st.caption("Start a capture to populate the realtime event stream.")


# ══════════════════════════════════════════════════════════════════════════════
#  ROUTER
# ══════════════════════════════════════════════════════════════════════════════

if not st.session_state.logged_in:
    if st.session_state.page == "register":
        show_register()
    else:
        show_login()
else:
    show_dashboard()