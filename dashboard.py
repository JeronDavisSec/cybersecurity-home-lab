import re
from datetime import datetime, timezone
import subprocess
import sys
from collections import Counter
from pathlib import Path
import html 

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

st.set_page_config(
    page_title="Cybersecurity Operations Dashboard",
    page_icon="🔐",
    layout="wide",
)

st.markdown("""
<div style="display:flex;justify-content:space-between;align-items:center;
padding:18px 22px;margin-bottom:22px;background:#111E30;
border:1px solid #2A405A;border-left:5px solid #31D7C0;border-radius:12px;">
  <div>
    <div style="color:#31D7C0;font-size:12px;letter-spacing:3px;font-weight:700;">
      JERONDAVISSEC / SECURITY LAB
    </div>
    <h1 style="border:0;margin:8px 0 4px;padding:0;font-size:30px;">
      SENTINEL
    </h1>
    <div style="color:#9DB3CC;">Security Operations Center · SSH Monitoring</div>
  </div>
  <div style="background:#12382F;color:#65F0D8;padding:9px 13px;
  border:1px solid #247A68;border-radius:8px;font-size:12px;font-weight:700;">
    ● MONITORING ACTIVE
  </div>
</div>
""", unsafe_allow_html=True)


DEFAULT_LOG = Path("logs") / "Sample-auth.log"
TIMESTAMP_PATTERN = re.compile(
    r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
)
FAILED_PATTERN = re.compile(
    r"Failed password for (?:invalid user )?(\S+) from ([0-9A-Fa-f:.]+)"
)
SUCCESS_PATTERN = re.compile(
    r"Accepted (?:password|publickey) for (\S+) from ([0-9A-Fa-f:.]+)"
)

st.sidebar.html("""
<div style="padding:12px 0 20px;">
    <div style="color:#31D7C0;
        font-size:30px;font-weight:800;
        letter-spacing:4px;">
        SENTINEL
    </div>

    <div style="color:#94A3B8;
        font-size:10px;letter-spacing:2px;">
        SECURITY OPERATIONS CENTER
    </div>

    <hr style="border:0;border-top:1px solid #2A405A;
        margin:20px 0;">

    <div style="color:#31D7C0;font-size:12px;
        font-weight:600;">
        ● DASHBOARD ONLINE
    </div>

    <div style="color:#64748B;font-size:11px;
        margin-top:6px;">
        JERONDAVISSEC / SECURITY LAB
    </div>
</div>
""")
st.sidebar.markdown("### OPERATIONS")

st.sidebar.radio(
    "Navigation",
    [
        "🏠 Overview",
        "🌐 Threat Monitoring",
        "🔎 Incident Investigation",
        "📋 Authentication Logs",
        "🛡️ System Audit"
    ],
    label_visibility="collapsed",
    key="soc_navigation"
)

st.sidebar.divider()
st.sidebar.markdown("### DETECTION SETTINGS")
threshold = st.sidebar.slider("Failed-login alert threshold", 3, 20, 5)
with st.sidebar.expander("📂 Log Management", expanded=False):
    uploaded_file = st.file_uploader(
        "Upload SSH authentication log",
        type=["log", "txt"]
    )
if uploaded_file:
    lines = uploaded_file.getvalue().decode("utf-8", errors="replace").splitlines()
    source_name = uploaded_file.name
elif DEFAULT_LOG.exists():
    lines = DEFAULT_LOG.read_text(encoding="utf-8", errors="replace").splitlines()
    source_name = str(DEFAULT_LOG)
else:
    lines = []
    source_name = "No log selected"

if not lines:
    st.warning("No log entries found. Check that logs/Sample-auth.log exists or upload a log.")
    st.stop()

failures = Counter()
successes = Counter()
failure_times = {}
success_times = {}
events = []
current_year = datetime.now().year
previous_month = None

for line in lines:
    failed = FAILED_PATTERN.search(line)
    success = SUCCESS_PATTERN.search(line)
    
    timestamp_match = TIMESTAMP_PATTERN.search(line)
    timestamp = None
    if timestamp_match:
        try:
            timestamp = datetime.strptime(
                f"{timestamp_match.group(1)} {current_year}",
                "%b %d %H:%M:%S %Y",
            )
            if previous_month is not None and timestamp.month < previous_month:
                current_year += 1
                timestamp = datetime.strptime(
                    f"{timestamp_match.group(1)} {current_year}",
                    "%b %d %H:%M:%S %Y",
                )
            previous_month = timestamp.month
        except ValueError:
            timestamp = None

    if failed:
        user, ip = failed.groups()
        failures[ip] += 1
        
        if timestamp is not None:
            failure_times.setdefault(ip, []).append(timestamp)

        events.append({
            "Event": "Failed login",
            "Username": user,
            "IP Address": ip,
            "Log Entry": line,
        })
    elif success:
        user, ip = success.groups()
        successes[ip] += 1
        
        if timestamp is not None:
            success_times.setdefault(ip, []).append((user, timestamp))

        events.append({
            "Event": "Successful login",
            "Username": user,
            "IP Address": ip,
            "Log Entry": line,
        })

suspicious_ips = {
    ip for ip, count in failures.items() if count >= threshold
}

critical_ips = set()

for ip in suspicious_ips:
    ip_failure_times = failure_times.get(ip, [])
    ip_success_times = success_times.get(ip, [])

    if ip_failure_times and ip_success_times:
        latest_failure = max(ip_failure_times)

        if any(timestamp > latest_failure for _, timestamp in ip_success_times):
            critical_ips.add(ip)

high_ips = suspicious_ips - critical_ips

# GLOBAL THREAT MONITORING
st.subheader("🌐 Global Threat Monitoring")
st.caption("Simulated global threat intelligence feed")

map_col, clock_col = st.columns([3, 1])

with map_col:
    threat_map = go.Figure()
        # Threat hotspot glow effect
    threat_map.add_trace(go.Scattergeo(
        lat=[40.71, 51.50, 50.11, 19.07, 35.68, 1.35, -23.55],
        lon=[-74.00, -0.12, 8.68, 72.87, 139.69, 103.82, -46.63],
        mode="markers",
        marker=dict(
            size=28,
            color="#FF5D6C",
            opacity=0.15,
            line=dict(width=0)
        ),
        hoverinfo="skip",
        showlegend=False
    ))

    threat_map.add_trace(go.Scattergeo(
        lat=[40.71, 51.50, 50.11, 19.07, 35.68, 1.35, -23.55],
        lon=[-74.00, -0.12, 8.68, 72.87, 139.69, 103.82, -46.63],
        text=[
            "New York",
            "London",
            "Frankfurt",
            "Mumbai",
            "Tokyo",
            "Singapore",
            "Sao Paulo"
        ],
        mode="markers",
        marker=dict(
            size=11,
            color="#FF5D6C",
            opacity=0.85,
            line=dict(width=1, color="#FF9BA5")
        ),
        hovertemplate=(
            "%{text}<br>"
            "Simulated Threat Activity"
            "<extra></extra>"
        )
    ))

    threat_map.update_geos(
        projection_type="natural earth",
        projection_rotation=dict(lon=0, lat=0),
center=dict(lat=15, lon=0),
projection_scale=1.0,
        showland=True,
        landcolor="#1B2D42",
        showocean=True,
        oceancolor="#0B1422",
        showcountries=True,
        countrycolor="#30465F",
        coastlinecolor="#30465F",
        showframe=False,
        bgcolor="#0B1422"
    )

    threat_map.update_layout(
        template="plotly_dark",
        paper_bgcolor="#0B1422",
        height=520,
        margin=dict(l=0, r=0, t=0, b=0),
        showlegend=False
    )

    st.plotly_chart(
        threat_map,
        use_container_width=True
    )
with clock_col:

    @st.fragment(run_every="1s")
    def utc_clock():
        st.html("""
    <div style="
        background:#111E30;
        border:1px solid #2A405A;
        border-radius:12px;
        padding:16px;
        margin-top:10px;
        font-size:14px;
    ">
        <div style="color:#94A3B8;
            font-size:12px;letter-spacing:2px;
            margin-bottom:14px;">
            GLOBAL THREAT STATUS
        </div>

        <div style="color:#31D7C0;font-weight:700;">
            ● DASHBOARD ACTIVE
        </div>

        <hr style="border:0;border-top:1px solid #2A405A;">

        <div style="display:flex;justify-content:space-between;
            margin-bottom:12px;">
            <span style="color:#94A3B8;">Simulated locations</span>
            <strong style="color:#E6EDF7;">07</strong>
        </div>

        <div style="display:flex;justify-content:space-between;
            margin-bottom:12px;">
            <span style="color:#94A3B8;">Simulated hotspots</span>
            <strong style="color:#FF5D6C;">07</strong>
        </div>

        <div style="display:flex;justify-content:space-between;">
            <span style="color:#94A3B8;">Detection engine</span>
            <strong style="color:#31D7C0;">SSH / T1110</strong>
        </div>

        <hr style="border:0;border-top:1px solid #2A405A;">

        <div style="color:#94A3B8;font-size:11px;
            letter-spacing:1px;">
            <span style="color:#31D7C0;">●</span>
            SIMULATED THREAT FEED
        </div>
    </div>
    """)
        now = datetime.now(timezone.utc)
        local_now = now.astimezone()

        st.html(f"""
        <div style="
            background:#111E30;
            border:1px solid #2A405A;
            border-radius:12px;
            padding:22px 12px;
            text-align:center;
        ">
            <div style="color:#94A3B8;
                font-size:12px;letter-spacing:3px;">
                UTC / SYSTEM TIME
            </div>

            <div style="color:#31D7C0;
                font-size:36px;font-weight:700;
                font-family:monospace;">
                {now.strftime('%H:%M:%S')}
            </div>

            <div style="color:#E6EDF7;font-size:13px;">
                {now.strftime('%d %b %Y').upper()}
            </div>
                        <hr style="border:0;border-top:1px solid #2A405A;
                margin:16px 0;">

            <div style="color:#94A3B8;
                font-size:11px;letter-spacing:2px;">
                LOCAL TIME / {local_now.strftime('%Z')}
            </div>

            <div style="color:#E6EDF7;
                font-size:24px;font-weight:700;
                font-family:monospace;">
                {local_now.strftime('%I:%M:%S %p')}
            </div>

            <div style="color:#94A3B8;font-size:12px;">
                {local_now.strftime('%d %b %Y').upper()}
            </div>
        </div>
        """)

    utc_clock()    
# SECURITY OVERVIEW KPI CARDS
def security_card(label, value, color, symbol, description):
    st.html(f"""
    <div style="
        background:#111E30;
        border:1px solid #2A405A;
        border-bottom:3px solid {color};
        border-radius:12px;
        padding:18px;
        min-height:145px;
    ">
        <div style="display:flex;
            justify-content:space-between;
            align-items:center;">
            <span style="color:#94A3B8;
                font-size:11px;font-weight:600;
                letter-spacing:1px;">
                {label}
            </span>
            <span style="font-size:22px;color:{color};">
                {symbol}
            </span>
        </div>

        <div style="color:{color};
            font-size:42px;font-weight:800;
            margin:8px 0;">
            {value:02d}
        </div>

        <div style="color:#94A3B8;font-size:12px;">
            {description}
        </div>
    </div>
    """)


col1, col2, col3, col4 = st.columns(4)

with col1:
    security_card(
        "FAILED LOGIN ATTEMPTS",
        sum(failures.values()),
        "#FF5D6C",
        "⛔",
        "Authentication failures"
    )

with col2:
    security_card(
        "SUSPICIOUS IP ADDRESSES",
        len(suspicious_ips),
        "#F5B942",
        "◎",
        "Detection threshold exceeded"
    )

with col3:
    security_card(
        "CRITICAL ALERTS",
        len(critical_ips),
        "#FF5D6C",
        "⚠",
        "Potential compromise"
    )

with col4:
    security_card(
        "SUCCESSFUL LOGINS",
        sum(successes.values()),
        "#31D7C0",
        "✓",
        "Accepted authentication"
    )

st.caption(f"Log source: {source_name} | Entries read: {len(lines)}")
st.divider()

st.markdown("""
<div style="display:flex;align-items:center;gap:12px;margin:24px 0 14px;">
  <div style="width:4px;height:28px;background:#FF5D6C;border-radius:4px;"></div>
  <div>
    <div style="font-size:21px;font-weight:750;color:#EAF3FF;">
      Threat Detection Center
    </div>
    <div style="font-size:12px;color:#8FA7C1;">
      SSH authentication alerts · Prioritized by severity
    </div>
  </div>
</div>
""", unsafe_allow_html=True)


if critical_ips:
    for ip in sorted(critical_ips):
        st.markdown(f"""
        <div style="background:#301A27;border:1px solid #FF5D6C;
        border-left:5px solid #FF5D6C;border-radius:10px;
        padding:16px 20px;margin:12px 0;">
            <div style="color:#FF7783;font-size:12px;
            font-weight:800;letter-spacing:2px;">● CRITICAL ALERT</div>
            <div style="color:#F5F7FB;font-size:20px;
            font-weight:700;margin:8px 0;">{ip}</div>
            <div style="color:#D6BFC7;">
                {failures[ip]} failed login attempts detected, with at least
                one successful login from this IP.
            </div>
        </div>
        """, unsafe_allow_html=True)

high_ips = suspicious_ips - critical_ips
if high_ips:
    for ip in sorted(high_ips):
        st.markdown(f"""
        <div style="background:#30291A;border:1px solid #E6B450;
        border-left:5px solid #E6B450;border-radius:10px;
        padding:16px 20px;margin:12px 0;">
            <div style="color:#F2C66D;font-size:12px;
            font-weight:800;letter-spacing:2px;">▲ HIGH SEVERITY</div>
            <div style="color:#F5F7FB;font-size:20px;
            font-weight:700;margin:8px 0;">{ip}</div>
            <div style="color:#D9D0BC;">
                {failures[ip]} failed login attempts reached the configured
                alert threshold.
            </div>
        </div>
        """, unsafe_allow_html=True)

if not suspicious_ips:
    st.success("No IP addresses reached the configured failed-login threshold.")

st.divider()
st.header("📊 Authentication Activity")

if failures:
    activity = pd.DataFrame(
        [
            {"IP Address": ip, "Failed Attempts": count}
            for ip, count in failures.most_common()
        ]
    )

    fig = px.bar(
        activity,
        x="IP Address",
        y="Failed Attempts",
        title="SSH Failed Authentication Attempts",
        color_discrete_sequence=["#FF5D6C"],
        template="plotly_dark",
    )

    fig.update_layout(
        paper_bgcolor="#0B1422",
        plot_bgcolor="#111E30",
        font=dict(color="#EAF3FF"),
        title_font=dict(size=18, color="#EAF3FF"),
        xaxis=dict(
            showgrid=False,
            title="Source IP Address",
        ),
        yaxis=dict(
            gridcolor="#263B52",
            title="Failed Attempts",
        ),
        margin=dict(l=20, r=20, t=60, b=30),
        height=380,
    )

    fig.update_traces(
        marker_line_color="#FF8994",
        marker_line_width=1,
        hovertemplate=(
            "IP Address: %{x}<br>"
            "Failed Attempts: %{y}<extra></extra>"
        ),
    )

    chart_left, chart_right = st.columns(2)

    chart_left.plotly_chart(fig, use_container_width=True)
    comparison = pd.DataFrame({
        "IP Address": sorted(set(failures) | set(successes)),
    })

    comparison["Failed Logins"] = comparison["IP Address"].map(failures).fillna(0)
    comparison["Successful Logins"] = comparison["IP Address"].map(successes).fillna(0)

    comparison_fig = px.bar(
        comparison,
        x="IP Address",
        y=["Failed Logins", "Successful Logins"],
        barmode="group",
        title="Failed vs. Successful Logins",
        color_discrete_map={
            "Failed Logins": "#FF5D6C",
            "Successful Logins": "#31D7C0",
        },
        template="plotly_dark",
    )

    comparison_fig.update_layout(
        paper_bgcolor="#0B1422",
        plot_bgcolor="#111E30",
        font=dict(color="#EAF3FF"),
        height=380,
        title_font=dict(size=18, color="#EAF3FF"),
        margin=dict(l=20, r=20, t=60, b=30),
        legend_title_text="Authentication Type",
        xaxis=dict(showgrid=False, title="Source IP Address"),
        yaxis=dict(gridcolor="#263B52", title="Login Count"),
    )

    chart_right.plotly_chart(comparison_fig, use_container_width=True)
    st.subheader("Failed Login Summary")
    st.html(
        """
        <style>
        .login-summary {
            width: 100%;
            border-collapse: collapse;
            background: #0B1422;
            color: #EAF3FF;
            border: 1px solid #263B52;
            border-radius: 10px;
            overflow: hidden;
        }
        .login-summary th {
            background: #111E30;
            color: #9CB1C8;
            text-align: left;
            padding: 10px 14px;
            font-size: 12px;
        }
        .login-summary td {
            padding: 10px 14px;
            border-top: 1px solid #263B52;
            font-size: 13px;
        }
        .login-summary td:last-child {
            color: #FF5D6C;
            font-weight: bold;
        }
        </style>
        """
        + activity.to_html(index=False, classes="login-summary", border=0)
    )

else:
    st.info("No failed login events were detected.")

st.subheader("Recent Authentication Activity")

if events:
    recent_events = events[-5:][::-1]
    activity_rows = []

    for event in recent_events:
        log_entry = str(event.get("Log Entry", "")).lower()

        event_status = str(next(
            (
                event.get(key)
                for key in ("Event", "Status", "Event Type", "Action", "Result")
                if event.get(key)
            ),
            "",
        )).upper()

        is_failed = (
            "FAIL" in event_status
            or "FAILED" in log_entry
            or "INVALID USER" in log_entry
        )

        status = "FAILED" if is_failed else "SUCCESS"
        status_color = "#FF5D6C" if is_failed else "#31D7C0"

        username = html.escape(str(event.get("Username", "Unknown")))
        ip = html.escape(str(event.get("IP Address", "Unknown")))

        activity_rows.append(f"""
        <div style="
            display:flex;
            justify-content:space-between;
            align-items:center;
            padding:10px 14px;
            border-bottom:1px solid #263B52;
            gap:12px;
        ">
            <span style="
                color:{status_color};
                font-weight:700;
                min-width:85px;
                font-size:12px;
            ">{status}</span>

            <span style="
                color:#EAF3FF;
                flex:1;
                font-size:13px;
            ">{username}</span>

            <span style="
                color:#9CB1C8;
                font-family:monospace;
                font-size:12px;
            ">{ip}</span>
        </div>
        """)

    st.html(
        """
        <div style="
            background:#0B1422;
            border:1px solid #263B52;
            border-radius:10px;
            overflow:hidden;
        ">
        """ + "".join(activity_rows) + "</div>",
    )

else:
    st.info("No authentication events found.")

st.divider()
st.header("🔎 Incident Investigation")

if suspicious_ips:
    selected_ip = st.selectbox(
        "Select an IP address to investigate",
        sorted(suspicious_ips),
    )

    ip_events = [
        event for event in events
        if event["IP Address"] == selected_ip
    ]

    failed_count = failures.get(selected_ip, 0)
    successful_count = successes.get(selected_ip, 0)

    col1, col2, col3 = st.columns(3)

    col1.metric("Failed Logins", failed_count)
    col2.metric("Successful Logins", successful_count)
    col3.metric("Severity", "CRITICAL" if selected_ip in critical_ips else "HIGH")

    usernames = sorted({
        event["Username"] for event in ip_events
    })

    st.subheader("Targeted User Accounts")
    st.write(", ".join(usernames) if usernames else "No usernames identified.")

    st.subheader("Attack Classification")
    st.write("MITRE ATT&CK: T1110 — Brute Force")

    with st.expander("📋 Authentication Event History", expanded=False):
        st.caption("Expand to review the full authentication log.")

        st.dataframe(
            pd.DataFrame(ip_events),
            use_container_width=True,
            hide_index=True,
            height=250,
        )

else:
    st.info("No suspicious IP addresses are currently available for investigation.")

st.caption("JeronDavisSec | Cybersecurity Home Lab | Defensive log analysis")


st.divider()
st.header("🛡️ Original SSH Analyzer Report")

analyzer_path = Path("Scripts") / "log-analyzer.py"

if st.button("Run Original Analyzer", type="primary"):
    result = subprocess.run(
        [
            sys.executable,
            str(analyzer_path),
            str(DEFAULT_LOG),
            "--threshold",
            str(threshold),
        ],
        capture_output=True,
        text=True,
        cwd=Path.cwd(),
    )

    if result.returncode == 0:
        st.success("Original analyzer completed successfully.")
        st.code(result.stdout, language="text")
    else:
        st.error("The original analyzer encountered an error.")
        st.code(result.stderr or result.stdout, language="text")


st.markdown("""
<style>
    .stApp {
        background: linear-gradient(145deg, #080F1D 0%, #101B2D 55%, #0A1423 100%);
        color: #E5EDF7;
    }

    [data-testid="stHeader"] {
        background: rgba(8, 15, 29, 0.92);
    }

    [data-testid="stSidebar"] {
        background: #0C1727;
        border-right: 1px solid #24354B;
    }

    h1, h2, h3 {
        color: #EAF3FF !important;
        letter-spacing: -0.4px;
    }

    h1 {
        border-bottom: 2px solid #31D7C0;
        padding-bottom: 12px;
    }

    [data-testid="stMetric"] {
        background: linear-gradient(145deg, #17283D, #101D30);
        border: 1px solid #2A405A;
        border-radius: 14px;
        padding: 18px 20px;
        box-shadow: 0 5px 18px rgba(0, 0, 0, 0.20);
    }

    [data-testid="stMetricLabel"] {
        color: #9DB3CC !important;
        font-size: 0.85rem;
    }

    [data-testid="stMetricValue"] {
        color: #48E0C6 !important;
        font-weight: 700;
    }

    [data-testid="stAlert"] {
        border-radius: 10px;
    }

    [data-testid="stDataFrame"] {
        border: 1px solid #2A405A;
        border-radius: 10px;
        overflow: hidden;
    }

    div.stButton > button {
        background: #24CDB7;
        color: #071421;
        border: none;
        border-radius: 8px;
        font-weight: 700;
        padding: 0.6rem 1rem;
    }

    div.stButton > button:hover {
        background: #65F0D8;
        color: #071421;
        border: none;
    }

    hr {
        border-color: #293B51;
    }

    [data-testid="stCaptionContainer"] {
        color: #8FA7C1;
    }
</style>
""", unsafe_allow_html=True)

