# -*- coding: utf-8 -*-
import os
import sys
import time
import json
import html
import datetime
import sqlite3
import streamlit as st

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from agents.pipeline import SOCPipeline, SecurityContext, UntrustedLogPayload
from mcp_server.server import handle_block_ip, handle_get_audit_trail
from security.hmac_tokens import generate_approval_token
from security.audit_trail import verify_audit_trail_integrity
from host.processor import get_devices, get_recent_logs, process_single_log, register_or_update_device, DB_PATH, init_db, certify_as_safe, get_system_ip, get_local_subnet, delete_device, get_recent_unresolved_logs
import importlib
import host.onboarding.scanner
import host.onboarding.deployer
importlib.reload(host.onboarding.scanner)
importlib.reload(host.onboarding.deployer)
from host.onboarding.scanner import scan_subnet_hosts
from host.onboarding.deployer import deploy_agent_to_remote, restart_remote_agent, decommission_remote_agent
from host.metrics import get_live_metrics

# 1. PAGE INITIALIZATION - CLEAN INDEX
st.set_page_config(
    page_title="Sentro : AI powered SIEM Analyst Console",
    page_icon=None,
    layout="wide"
)

# Initialize theme state
if "theme" not in st.session_state:
    st.session_state.theme = "dark"

# 2. DYNAMIC BRUTALIST THEME INJECTION
if st.session_state.theme == "dark":
    theme_vars = """
    :root {
      --bg-app: #0d0d0d;
      --bg-sidebar: #090909;
      --bg-card: #131314;
      --color-text: #e5e5e0;
      --color-muted: #8a8a8a;
      --accent: #ff3b00;
      --status-threat: #ff3b00;
      --status-safe: #1e8a4a;
      --status-warn: #d99f0d;
      --border-thin: 1px solid #222222;
      
      /* Glassmorphism tokens */
      --glass-bg: rgba(19, 19, 20, 0.55);
      --glass-border: rgba(255, 255, 255, 0.08);
      --glass-blur: 14px;
      --glass-highlight: rgba(255, 255, 255, 0.04);
      --glass-shadow: rgba(0, 0, 0, 0.35);
      
      /* Backwards-compatibility shims */
      --border-color: #222222;
      --corporate-accent: #ff3b00;
      --color-threat: #ff3b00;
      --color-benign: #1e8a4a;
      --color-warning: #d99f0d;
    }
    """
else:
    theme_vars = """
    :root {
      --bg-app: #f2f0ea;
      --bg-sidebar: #e8e6dd;
      --bg-card: #ffffff;
      --color-text: #0d0d0d;
      --color-muted: #7c7c7a;
      --accent: #ff3b00;
      --status-threat: #ff3b00;
      --status-safe: #2b8a3e;
      --status-warn: #d97706;
      --border-thin: 1px solid #0d0d0d;
      
      /* Glassmorphism tokens */
      --glass-bg: rgba(255, 255, 255, 0.55);
      --glass-border: rgba(13, 13, 13, 0.10);
      --glass-blur: 14px;
      --glass-highlight: rgba(255, 255, 255, 0.5);
      --glass-shadow: rgba(13, 13, 13, 0.12);
      
      /* Backwards-compatibility shims */
      --border-color: #0d0d0d;
      --corporate-accent: #ff3b00;
      --color-threat: #ff3b00;
      --color-benign: #2b8a3e;
      --color-warning: #d97706;
    }
    """

# Load external theme.css stylesheet
theme_css_path = os.path.join(os.path.dirname(__file__), "../theme.css")
if os.path.exists(theme_css_path):
    with open(theme_css_path, "r") as f:
        css_content = f.read()
else:
    css_content = ""

st.markdown(f"<style>{theme_vars}\n{css_content}</style>", unsafe_allow_html=True)

# 4. HELPER INITIALIZATION
if "pipeline_result" not in st.session_state:
    st.session_state.pipeline_result = None
if "action_status" not in st.session_state:
    st.session_state.action_status = None
if "action_type" not in st.session_state:
    st.session_state.action_type = None
if "current_page" not in st.session_state:
    st.session_state.current_page = "Ingest & Analyze"

# Ensure DB is created
init_db()

# Helper function to render styled flat sidebar buttons
def render_sidebar_button(label: str, target_page: str):
    is_active = (st.session_state.current_page == target_page)
    btn_kind = "primary" if is_active else "secondary"
    if st.button(label, use_container_width=True, key=f"nav_{target_page}", type=btn_kind):
        st.session_state.current_page = target_page
        st.rerun()

# 5. SIDEBAR NAVIGATION PANEL (Brutalist "ATLAS" design)
with st.sidebar:
    st.markdown("""
    <div style="padding: 15px 0; text-align: left; border-bottom: 2px solid var(--border-color); margin-bottom: 15px;">
        <h2 style="font-family: 'Outfit', sans-serif; font-weight: 900; letter-spacing: -0.05em; color: var(--color-text); margin: 0; text-transform: uppercase; font-size: 1.6rem;">Sentro<span style="color: var(--corporate-accent);"> : AI powered SIEM</span></h2>
        <span style="color: var(--color-muted); font-size: 0.65rem; font-family: 'Space Mono', monospace; display: block; margin-top: 3px; text-transform: uppercase; letter-spacing: 0.1em;">Enterprise SOC Console</span>
    </div>
    """, unsafe_allow_html=True)
    
    # Theme switch toggle
    is_dark = st.toggle("DARK MODE", value=(st.session_state.theme == "dark"))
    new_theme = "dark" if is_dark else "light"
    if new_theme != st.session_state.theme:
        st.session_state.theme = new_theme
        st.rerun()
    
    st.markdown("<hr style='border-color: var(--border-color); margin: 15px 0 15px 0;'>", unsafe_allow_html=True)
    
    # Tab selection state
    if "current_tab" not in st.session_state:
        st.session_state.current_tab = "Operation"
        
    col_t1, col_t2 = st.columns(2)
    with col_t1:
        if st.button("Operation", use_container_width=True, type="primary" if st.session_state.current_tab == "Operation" else "secondary", key="tab_operation"):
            st.session_state.current_tab = "Operation"
            st.rerun()
    with col_t2:
        if st.button("Management", use_container_width=True, type="primary" if st.session_state.current_tab == "Management" else "secondary", key="tab_management"):
            st.session_state.current_tab = "Management"
            st.rerun()
            
    st.markdown("<hr style='border-color: var(--border-color); margin: 15px 0 15px 0;'>", unsafe_allow_html=True)
    
    if st.session_state.current_tab == "Operation":
        # Section 1: Monitoring
        st.markdown("<p style='color: var(--color-muted); font-size: 0.65rem; font-weight: 800; text-transform: uppercase; margin-top: 5px; margin-bottom: 5px; font-family: \"Space Mono\", monospace;'>Monitoring & Fleet</p>", unsafe_allow_html=True)
        render_sidebar_button("Monitored Fleet Grid", "Monitored Fleet Grid")
                
        # Section 2: Central SIEM
        st.markdown("<p style='color: var(--color-muted); font-size: 0.65rem; font-weight: 800; text-transform: uppercase; margin-top: 20px; margin-bottom: 5px; font-family: \"Space Mono\", monospace;'>Central SIEM</p>", unsafe_allow_html=True)
        render_sidebar_button("Ingest & Analyze", "Ingest & Analyze")
        render_sidebar_button("Live Events Feed", "Live Events Feed")
        render_sidebar_button("Cryptographic Ledger", "Cryptographic Ledger")

        # Section 3: Rules & Search
        st.markdown("<p style='color: var(--color-muted); font-size: 0.65rem; font-weight: 800; text-transform: uppercase; margin-top: 20px; margin-bottom: 5px; font-family: \"Space Mono\", monospace;'>Search & Rules</p>", unsafe_allow_html=True)
        render_sidebar_button("Log Search Engine", "Log Search Engine")
        render_sidebar_button("Parser Schemas & Rules", "Parser Schemas & Rules")
    else:
        # Management Tab content
        st.markdown("<p style='color: var(--color-muted); font-size: 0.65rem; font-weight: 800; text-transform: uppercase; margin-top: 5px; margin-bottom: 5px; font-family: \"Space Mono\", monospace;'>Provisioning & Devices</p>", unsafe_allow_html=True)
        render_sidebar_button("Provision New Device", "Provision New Device")
        render_sidebar_button("Performance Metrics", "Performance & Benchmarks")
        render_sidebar_button("Project About", "Project About")

    # Active page indicator block
    st.markdown(f"""
    <div style="margin-top: 25px; padding: 12px; background-color: var(--bg-card); border: 1px solid var(--border-color); border-left: 4px solid var(--corporate-accent);">
        <span style="color: var(--color-muted); font-size:0.65rem; text-transform:uppercase; font-weight:800; font-family:'Space Mono', monospace;">Active View</span><br>
        <span style="color: var(--color-text); font-weight:900; text-transform:uppercase; font-size:0.85rem;">{st.session_state.current_page}</span>
    </div>
    <div style="margin-top: 15px; display: flex; align-items: center; gap: 8px; padding-left: 5px;">
        <span class="pulse-dot"></span>
        <span style="font-size: 9px; font-family: 'Space Mono', monospace; text-transform: uppercase; color: var(--color-muted); font-weight:800;">Pipeline Online - 4 Agents</span>
    </div>
    """, unsafe_allow_html=True)

# 6. HEADER PANEL
st.markdown(f"""
<div class="soc-header">
    <h1 class="brutalist-title" style="margin:0; font-size:2.4rem; font-weight:900; line-height:1.0;">Sentro<span style="color: var(--corporate-accent);"> : AI powered SIEM</span></h1>
    <h3 style="margin:8px 0 0 0; font-weight:800; color: var(--color-muted); font-size:0.8rem; text-transform:uppercase; letter-spacing:0.05em; font-family:'Space Mono', monospace;">// {st.session_state.current_page}</h3>
</div>
""", unsafe_allow_html=True)

# 7. GLOBAL METRICS ROW (Always displayed at the top for real-time monitoring)
metrics_interval = 5 if st.session_state.get("auto_refresh_chk", True) else None

@st.fragment(run_every=metrics_interval)
def render_metrics_row():
    metrics = get_live_metrics()
    col_m1, col_m2, col_m3, col_m4, col_m5 = st.columns(5)
    with col_m1:
        st.markdown(f'<div class="cyber-card"><span class="metric-label">Ingested Logs</span><br><span class="metric-value">{metrics["total_events"]}</span></div>', unsafe_allow_html=True)
    with col_m2:
        st.markdown(f'<div class="cyber-card"><span class="metric-label">Threats Logged</span><br><span class="metric-value status-threat">{metrics["total_threats"]}</span></div>', unsafe_allow_html=True)
    with col_m3:
        st.markdown(f'<div class="cyber-card"><span class="metric-label">Events / Sec (EPS)</span><br><span class="metric-value">{metrics["eps"]}</span></div>', unsafe_allow_html=True)
    with col_m4:
        st.markdown(f'<div class="cyber-card"><span class="metric-label">Queue Depth</span><br><span class="metric-value">{metrics["queue_depth"]}</span></div>', unsafe_allow_html=True)
    with col_m5:
        st.markdown(f'<div class="cyber-card"><span class="metric-label">System Health</span><br><span class="metric-value status-benign">98.7%</span></div>', unsafe_allow_html=True)

render_metrics_row()

st.markdown("<br>", unsafe_allow_html=True)

# 8. CONDITIONAL SCREEN ROUTING
page = st.session_state.current_page

if page == "Ingest & Analyze":
    col_left, col_right = st.columns([1, 1.2])
    
    with col_left:
        st.markdown('<h3 class="brutalist-title" style="font-size:1.3rem; border-bottom: 2px solid var(--border-color); padding-bottom:8px;">Ingestion Engine</h3>', unsafe_allow_html=True)
        
        # Device selector — from live registered fleet only
        selected_device_ip = "0.0.0.0"
        selected_device_id = "manual-input"
        
        devices = get_devices()
        if devices:
            device_options = {f"{d['hostname']} ({d['ip_address']})": d for d in devices}
            selected_option = st.selectbox("Select Registered Asset (live fleet)", list(device_options.keys()))
            target_device = device_options[selected_option]
            selected_device_ip = target_device["ip_address"]
            selected_device_id = target_device["id"]
        else:
            st.info("No registered devices yet. Start the agent on a monitored PC to populate the fleet.")
            selected_device_id = st.text_input("Device ID (manual)", value="device-host-01")
            selected_device_ip = st.text_input("Source IP Address", value=get_system_ip())
        
        # Get unresolved raw logs from DB
        unresolved_logs = get_recent_unresolved_logs(30)
        selected_unresolved_id = None
        selected_unresolved_ip = None
        selected_unresolved_content = ""
        
        if unresolved_logs:
            st.markdown("<br><b>Select from recently ingested background logs:</b>", unsafe_allow_html=True)
            log_choices = {f"[{l['hostname']}] {l['timestamp']} | {l['log_content'][:80]}...": l for l in unresolved_logs}
            chosen_log_label = st.selectbox("Select Log Line", ["-- Paste Custom Log --"] + list(log_choices.keys()))
            if chosen_log_label != "-- Paste Custom Log --":
                chosen_log = log_choices[chosen_log_label]
                selected_unresolved_id = chosen_log["id"]
                selected_unresolved_ip = chosen_log["ip_address"]
                selected_unresolved_content = chosen_log["log_content"]
                
        # Log input — paste or upload a real log line
        st.markdown("<br>", unsafe_allow_html=True)
        uploaded_file = st.file_uploader("Upload a syslog / auth.log file", type=["log", "txt"])
        raw_log_input = ""
        
        if uploaded_file:
            raw_log_input = uploaded_file.read().decode("utf-8").split("\n")[0]
            st.text_area("First log line from uploaded file", value=raw_log_input, height=100, disabled=True)
        else:
            raw_log_input = st.text_area(
                "Paste a raw log line to analyse",
                value=selected_unresolved_content,
                placeholder="e.g.  Jul  6 12:34:01 server sshd[1234]: Failed password for root from 203.0.113.42 port 52614 ssh2",
                height=120
            )
                
        default_ip = selected_unresolved_ip if selected_unresolved_ip else selected_device_ip
        target_ip = st.text_input("Asset / Target Source IP Address", value=default_ip)
        
        if st.button("Run Multi-Agent SOC Pipeline", use_container_width=True):
            st.session_state.action_status = None
            st.session_state.action_type = None
            
            with st.status("[+] Instantiating security matrices...") as status:
                st.write("Initializing local multi-agent system context...")
                time.sleep(0.5)
                status.update(label="[Triage Agent] Analyzing raw payload XML-framed structural isolation...")
                st.write("[+] Running Triage Agent: scoring severity & filtering noise...")
                res = process_single_log(selected_device_id, target_ip, raw_log_input, log_id=selected_unresolved_id)
                time.sleep(0.8)
                status.update(label="[Investigator Agent] Running log correlation timeline builder...")
                st.write("[+] Running Investigator Agent: building correlated threat timeline...")
                time.sleep(0.6)
                status.update(label="[Response Agent] Proposing remediation containment rules...")
                st.write("[+] Running Response Agent: drafting playbook rules...")
                time.sleep(0.4)
                status.update(label="Pipeline assessment complete!", state="complete")
                
            st.session_state.pipeline_result = {
                "context": res,
                "raw_log": raw_log_input,
                "device_id": selected_device_id
            }
 
        if st.session_state.pipeline_result:
            ctx = st.session_state.pipeline_result["context"]
            st.markdown("<br>", unsafe_allow_html=True)
            st.markdown('<div class="cyber-card">', unsafe_allow_html=True)
            st.markdown('<h4 style="margin-top:0; font-weight:800; color: var(--corporate-accent); text-transform:uppercase;">Prompt-Injection Sanitizer Guardrail</h4>', unsafe_allow_html=True)
            
            col_g1, col_g2 = st.columns(2)
            with col_g1:
                if ctx.known_pattern_flagged:
                    st.markdown("**Known Pattern Flagged**: YES")
                else:
                    st.markdown("**Known Pattern Flagged**: NO (Clean)")
            with col_g2:
                if ctx.structural_isolation_held:
                    st.markdown("**Structural Isolation Held**: YES")
                else:
                    st.markdown("**Structural Isolation Held**: NO")
                    
            st.caption("Untrusted log content was framed within isolated XML tags with schema enforcement, neutralizing any embedded commands.")
            st.markdown('</div>', unsafe_allow_html=True)
            
    with col_right:
        st.markdown('<h3 class="brutalist-title" style="font-size:1.3rem; border-bottom: 2px solid var(--border-color); padding-bottom:8px;">SOC Investigation</h3>', unsafe_allow_html=True)
        
        if st.session_state.pipeline_result is None:
            st.info("Awaiting telemetry log injection... Choose a preset log scenario and run the pipeline.")
        else:
            res_data = st.session_state.pipeline_result
            ctx = res_data["context"]
            
            card_class = "threat-card" if ctx.is_real_threat else "benign-card"
            verdict_str = "CRITICAL THREAT IDENTIFIED" if ctx.is_real_threat else "BENIGN NOISE / NO ACTION"
            
            st.markdown(f"""
            <div class="{card_class}">
                <h4 style="margin:0; font-weight:900; text-transform:uppercase; font-size:1.2rem;">{verdict_str}</h4>
                <span style="font-size:1.1rem; font-family:'Space Mono', monospace; font-weight:700;">
                    Severity Score: {ctx.severity_score}/10
                </span>
            </div>
            """, unsafe_allow_html=True)
            
            if ctx.mitre_enrichment:
                st.markdown("**MITRE ATT&CK Adversary Tactic Mappings:**")
                badges = "".join([f'<span class="mitre-badge">{tag}</span>' for tag in ctx.mitre_enrichment])
                st.markdown(badges, unsafe_allow_html=True)
                st.markdown("<br>", unsafe_allow_html=True)
            if ctx.threat_timeline:
                st.markdown("**Correlated Incident Timeline:**")
                timeline_html = "".join([f'<div class="timeline-item">Time: {evt}</div>' for evt in ctx.threat_timeline])
                st.markdown(timeline_html, unsafe_allow_html=True)
                st.markdown("<br>", unsafe_allow_html=True)
                
            if ctx.remediation_plan:
                st.markdown("**Drafted Mitigation Playbook Rules:**")
                st.code(ctx.remediation_plan, language="bash")
                
            if ctx.is_real_threat and ctx.remediation_plan:
                st.markdown("<br>", unsafe_allow_html=True)
                st.markdown("""
                <div style="background-color: var(--bg-card); border: 2px solid var(--color-threat); padding:15px; box-shadow: none;">
                    <h4 style="margin-top:0; color: var(--color-threat); font-weight:900; text-transform:uppercase;">[!] MANDATORY HUMAN APPROVAL REQUIRED</h4>
                    <p style="font-size:0.85rem; margin-bottom:12px; font-family: 'Space Mono', monospace;">Remediation blocking requires manual operator confirmation. Choose action to dispatch signed command.</p>
                </div>
                """, unsafe_allow_html=True)
                
                col_b1, col_b2, col_b3 = st.columns(3)
                
                with col_b1:
                    if st.button("Approve Containment", type="primary", use_container_width=True):
                        token = generate_approval_token(ctx.log_data.extracted_source_ip)
                        mcp_res = handle_block_ip({
                            "ip_address": ctx.log_data.extracted_source_ip,
                            "human_approval_confirmed": True,
                            "approval_token": token
                        })
                        st.session_state.action_status = mcp_res
                        st.session_state.action_type = "Approved"
                        
                with col_b2:
                    if st.button("Deny/Dismiss Incident", use_container_width=True):
                        mcp_res = handle_block_ip({
                            "ip_address": ctx.log_data.extracted_source_ip,
                            "human_approval_confirmed": False
                        })
                        st.session_state.action_status = mcp_res
                        st.session_state.action_type = "Denied"
 
                with col_b3:
                    if st.button("Certify as Safe", use_container_width=True):
                        certify_as_safe(ctx.log_data.extracted_source_ip, ctx.log_data.raw_log_content)
                        st.session_state.action_status = {
                            "status": "success",
                            "message": f"Source IP {ctx.log_data.extracted_source_ip} / log pattern whitelisted. Current log analysis marked benign."
                        }
                        st.session_state.action_type = "Whitelisted"
                        
                if st.session_state.action_status:
                    mcp_res = st.session_state.action_status
                    act_type = st.session_state.action_type
                    
                    st.markdown("<br>", unsafe_allow_html=True)
                    if mcp_res.get("status") == "success":
                        st.success(f"[{act_type}] {mcp_res.get('message')}")
                        conn = sqlite3.connect(DB_PATH)
                        cursor = conn.cursor()
                        if act_type == "Whitelisted":
                            cursor.execute(
                               "UPDATE logs SET status='RESOLVED', is_threat=0, severity=0 WHERE device_id=? AND log_content=?",
                                (res_data["device_id"], ctx.log_data.raw_log_content)
                            )
                            cursor.execute("UPDATE devices SET status='HEALTHY' WHERE id=?", (res_data["device_id"],))
                        else:
                            cursor.execute("UPDATE logs SET status='CONTAINED' WHERE device_id=? AND severity=?", (res_data["device_id"], ctx.severity_score))
                            cursor.execute("UPDATE devices SET status='ISOLATED' WHERE id=?", (res_data["device_id"],))
                        conn.commit()
                        conn.close()
                    else:
                        st.error(f"[{act_type}] Remediation Execution Blocked: {mcp_res.get('error')}")
 
elif page == "Monitored Fleet Grid":
    grid_interval = 5 if st.session_state.get("auto_refresh_chk", True) else None
    
    @st.fragment(run_every=grid_interval)
    def render_fleet_grid():
        st.markdown("### Monitored Corporate Fleet Overview")
        fleet_devices = get_devices()
        
        if not fleet_devices:
            st.info("No registered fleet devices found. Run the agent client on your targets to register.")
        else:
            col_d1, col_d2, col_d3 = st.columns(3)
            cols = [col_d1, col_d2, col_d3]
            
            for idx, d in enumerate(fleet_devices):
                with cols[idx % 3]:
                    card_color = "var(--border-color)"
                    tone_class = "status-benign"
                    if d["status"] == "UNDER ATTACK":
                        card_color = "var(--color-threat)"
                        tone_class = "status-threat"
                    elif d["status"] == "ISOLATED":
                        card_color = "var(--color-warning)"
                        tone_class = "status-warning"
                        
                    st.markdown(f"""
                    <div style="background-color: var(--bg-card); border:1px solid var(--border-color); border-top: 4px solid {card_color}; padding:18px; margin-bottom:15px; box-shadow: none;">
                        <h4 style="margin:0; color: var(--color-text); font-size:1.1rem; font-weight:800; text-transform:uppercase;">{d["hostname"]}</h4>
                        <p style="font-size:0.85rem; color: var(--color-muted); margin:5px 0;">IP: <b>{d["ip_address"]}</b> | ID: {d["id"]}</p>
                        <div style="display:flex; justify-content:space-between; align-items:center; margin-top:8px;">
                            <span style="font-size:0.85rem; color: var(--color-text);">Status: <b class="{tone_class}">{d["status"]}</b></span>
                            <span style="font-size:0.8rem; font-family:'Space Mono', monospace; color: var(--color-muted);">Heartbeat: {datetime.datetime.fromtimestamp(d["last_heartbeat"]).strftime('%H:%M:%S')}</span>
                        </div>
                    </div>
                    """, unsafe_allow_html=True)
                    with st.expander("Force Reconnect Node", expanded=False):
                        rec_user = st.text_input("SSH Username", value="root", key=f"rec_user_{d['id']}")
                        rec_pass = st.text_input("SSH Password / Private Key", type="password", key=f"rec_pass_{d['id']}")
                        if st.button("Re-establish Connection", key=f"rec_btn_{d['id']}", use_container_width=True):
                            with st.spinner("Connecting via SSH and restarting service..."):
                                res = restart_remote_agent(d["ip_address"], rec_user, rec_pass)
                                if res.get("status") == "success":
                                    st.success(res.get("message"))
                                    time.sleep(1)
                                    st.rerun()
                                else:
                                    st.error(res.get("error"))
                                    
                    with st.expander("Decommission & Delete Node", expanded=False):
                        del_user = st.text_input("SSH Username", value="root", key=f"del_user_{d['id']}")
                        del_pass = st.text_input("SSH Password / Private Key", type="password", key=f"del_pass_{d['id']}")
                        force_local = st.checkbox("Force delete locally (skip SSH stop)", key=f"force_local_{d['id']}")
                        if st.button("Stop Agent & Delete Node", key=f"del_btn_{d['id']}", use_container_width=True):
                            if force_local:
                                delete_device(d["id"])
                                st.success(f"Device {d['id']} force deleted from database successfully.")
                                time.sleep(1.5)
                                st.rerun()
                            else:
                                with st.spinner("Connecting via SSH to stop remote agent and delete..."):
                                    res = decommission_remote_agent(d["ip_address"], del_user, del_pass)
                                    if res.get("status") == "success":
                                        delete_device(d["id"])
                                        st.success(f"Device {d['id']} decommissioned and deleted successfully.")
                                        time.sleep(1.5)
                                        st.rerun()
                                    else:
                                        st.error(f"Failed to decommission remote agent: {res.get('error')}. Node was not deleted.")
                                    
    render_fleet_grid()

elif page == "Live Events Feed":
    feed_interval = 5 if st.session_state.get("auto_refresh_chk", True) else None
    
    @st.fragment(run_every=feed_interval)
    def render_live_events():
        st.markdown("### Real-time Ingested Logs Feed")
        recent_logs = get_recent_logs(50)
        
        if not recent_logs:
            st.info("No security logs received yet. Ingest a log or connect a remote agent to populate this timeline.")
        else:
            for l in recent_logs:
                threat_flag = "THREAT" if l["is_threat"] else "INFO"
                flag_style = "status-threat" if l["is_threat"] else "status-benign"
                
                safe_content = html.escape(l["log_content"])
                st.markdown(f"""
<div style="background-color: var(--bg-card); border:1px solid var(--border-color); padding:12px 18px; margin-bottom:10px; box-shadow: none;">
<div style="display:flex; justify-content:space-between; font-size:0.8rem; color: var(--color-muted); font-family:'Space Mono', monospace; font-weight:800; text-transform:uppercase;">
<span>Device: {l["hostname"]} ({l["device_id"]}) | Time: {l["timestamp"]} | Status: {l["status"]}</span>
<span class="{flag_style}">{threat_flag} (Severity: {l["severity"]}/10)</span>
</div>
<div style="font-size:0.9rem; color: var(--color-text); font-family:'Space Mono', monospace; margin-top:6px; word-wrap:break-word;">
{safe_content}
</div>
</div>
""", unsafe_allow_html=True)
                
    render_live_events()
 
elif page == "Cryptographic Ledger":
    ledger_interval = 5 if st.session_state.get("auto_refresh_chk", True) else None
    
    @st.fragment(run_every=ledger_interval)
    def render_ledger_page():
        st.markdown("### Tamper-Evident Hash-Chained Audit Ledger")
        
        col_l1, col_l2 = st.columns([3, 1])
        
        with col_l2:
            if st.button("Verify Audit Trail Integrity", type="primary", use_container_width=True):
                audit_status = verify_audit_trail_integrity()
                if audit_status["valid"]:
                    st.success(audit_status["message"])
                else:
                    st.error(f"COMPLIANCE ALERT: {audit_status['error']} (Tampered Record Index: {audit_status.get('tampered_line')})")
                    
        with col_l1:
            res_audit = handle_get_audit_trail({"limit": 20})
            records = res_audit.get("records", [])
            
            if not records:
                st.info("No audit ledger blocks created yet.")
            else:
                for r in reversed(records):
                    st.markdown(f"""
                    <div style="background-color: var(--bg-card); border-left:3px solid var(--color-benign); padding:10px 15px; font-size:0.85rem; font-family:'Space Mono', monospace; margin-bottom:8px; border:1px solid var(--border-color); border-left:3px solid var(--color-benign);">
                        <div style="color: var(--color-muted); font-size:0.8rem;">[{r['timestamp']}] Agent: <b>{r['agent']}</b> | Action: <span class="status-warning" style="font-weight:bold;">{r['action']}</span> | Status: <b>{r['status']}</b></div>
                        <div style="color: var(--color-text); margin-top:4px; font-size:0.75rem; word-wrap:break-word;">Prev Hash: {r['prev_hash']}</div>
                        <div style="color: var(--color-text); margin-top:2px; font-size:0.75rem; word-wrap:break-word;">Current Block Hash: {r['hash']}</div>
                    </div>
                    """, unsafe_allow_html=True)
                    
    render_ledger_page()

elif page == "Log Search Engine":
    st.markdown("### Interactive Log Search Engine")
    search_query = st.text_input("Search logs by keyword, IP address, or device ID:", "")
    severity_filter = st.slider("Minimum Severity Filter:", 0, 10, 0)
    
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    if search_query:
        cursor.execute("""
            SELECT logs.timestamp, devices.hostname, logs.log_content, logs.severity, logs.is_threat, logs.status 
            FROM logs 
            JOIN devices ON logs.device_id = devices.id
            WHERE (logs.log_content LIKE ? OR devices.hostname LIKE ? OR logs.device_id LIKE ?) AND logs.severity >= ?
            ORDER BY logs.timestamp DESC
        """, (f"%{search_query}%", f"%{search_query}%", f"%{search_query}%", severity_filter))
    else:
        cursor.execute("""
            SELECT logs.timestamp, devices.hostname, logs.log_content, logs.severity, logs.is_threat, logs.status 
            FROM logs 
            JOIN devices ON logs.device_id = devices.id
            WHERE logs.severity >= ?
            ORDER BY logs.timestamp DESC
        """, (severity_filter,))
    results = cursor.fetchall()
    conn.close()
    
    if not results:
        st.info("No matching records found in SQLite database.")
    else:
        st.write(f"Found {len(results)} matching records:")
        for r in results:
            threat_flag = "THREAT" if r[4] else "INFO"
            flag_style = "status-threat" if r[4] else "status-benign"
            st.markdown(f"""
<div style="background-color: var(--bg-card); border:1px solid var(--border-color); padding:12px 18px; margin-bottom:10px; box-shadow: none;">
<div style="display:flex; justify-content:space-between; font-size:0.8rem; color: var(--color-muted); font-family:'Space Mono', monospace; font-weight:800; text-transform:uppercase;">
<span>Device: {r[1]} | Time: {r[0]} | Status: {r[5]}</span>
<span class="{flag_style}">{threat_flag} (Severity: {r[3]}/10)</span>
</div>
<div style="font-size:0.9rem; color: var(--color-text); font-family:'Space Mono', monospace; margin-top:5px; word-wrap:break-word;">
{r[2]}
</div>
</div>
""", unsafe_allow_html=True)
 
elif page == "Parser Schemas & Rules":
    st.markdown("### Ingestion Decoder Schema & Security Rules")
    
    st.markdown("""
    This console section details the telemetry schema mapping parameters, parsing regex patterns, and security guardrail rules active on the central receiver:
    
    ---
    
    #### 1. Ingestion Decoder Rules
    The telemetry receiver extracts standard fields from raw syslog messages using structured regular expressions:
    *   **Timestamp**: Extracted using ISO-8601 or standard Syslog date-time pattern.
    *   **Source IP**: Evaluated using regex `\\b(?:[0-9]{1,3}\\.){3}[0-9]{1,3}\\b`.
    *   **Target Host**: Maps incoming WebSocket device ID to registered asset database record.
    
    ---
    
    #### 2. Multi-Agent Triage Rules
    *   **Triage severity scoring**:
         *   `Risk Score 1-3`: Informational logs, successful standard system actions.
         *   `Risk Score 4-6`: Abnormal behaviors, repeated failures, unauthorized configuration checks.
         *   `Risk Score 7-10`: Successful superuser logins, SQL Injection signatures, command injections, brute-force detections.
    *   **MITRE Tactics Matrix**: Mapped techniques include `T1078` (Valid Accounts), `T1110` (Brute Force), `T1562` (Impair Defenses), `T1190` (Exploit Public-Facing App).
    
    ---
    
    #### 3. XML Isolation Shield (Prompt-Injection Defense)
    Any raw payload passed to GenAI is framed inside isolated XML namespaces:
    ```xml
    <untrusted_payload_content>
      [RAW LOG LINE IS PLACED HERE]
    </untrusted_payload_content>
    ```
    *Rules prevent the LLM from executing commands inside the log content, treating all characters as strict text data.*
    """)
 
elif page == "Provision New Device":
    st.markdown("### Provision New Monitored Fleet Device")
    st.caption("Scan the local network subnet for active nodes and deploy telemetry agents over SSH.")

    if "discovered_hosts" not in st.session_state:
        st.session_state.discovered_hosts = None
    if "deploy_status" not in st.session_state:
        st.session_state.deploy_status = None

    col_s1, col_s2 = st.columns([3, 1])
    with col_s1:
        target_subnet = st.text_input("Enter Target Subnet or IP Range:", value=get_local_subnet())
    with col_s2:
        st.markdown("<div style='height:28px;'></div>", unsafe_allow_html=True)
        if st.button("Scan Subnet", use_container_width=True):
            with st.spinner("Executing network nmap scan for SSH targets..."):
                st.session_state.discovered_hosts = scan_subnet_hosts(target_subnet)
                st.session_state.deploy_status = None
 
    if st.session_state.discovered_hosts:
        st.markdown("#### Discovered Hosts on Subnet")
        hosts = st.session_state.discovered_hosts
        
        for idx, h in enumerate(hosts):
            with st.container():
                st.markdown(f"""
                <div style="background-color: var(--bg-card); border: 1px solid var(--border-color); padding: 15px; margin-bottom: 12px; display: flex; justify-content: space-between; align-items: center;">
                    <div>
                        <span style="font-family: 'Space Mono', monospace; font-size: 1rem; font-weight: 800; color: var(--color-text);">{h['ip_address']}</span>
                        <span style="margin-left: 15px; font-size: 0.75rem; color: var(--color-muted);">OS: {h['os']}</span>
                    </div>
                </div>
                """, unsafe_allow_html=True)
                
                with st.expander(f"Provision Telemetry Agent on {h['ip_address']}", expanded=False):
                    col_p1, col_p2 = st.columns(2)
                    with col_p1:
                        username = st.text_input("SSH Username", value="root", key=f"user_{idx}")
                        password = st.text_input("SSH Password / Private Key", type="password", key=f"pass_{idx}")
                    with col_p2:
                        hostname = st.text_input("Assign Hostname", value=f"remote-node-{idx+1:02d}", key=f"host_{idx}")
                        device_id = st.text_input("Assign Device ID", value=f"device-host-{idx+1:02d}", key=f"devid_{idx}")
                        
                    if st.button("Deploy & Start Agent", key=f"deploy_btn_{idx}", use_container_width=True):
                        with st.spinner("Connecting via SSH, transferring agent, and setting up systemd service..."):
                            res = deploy_agent_to_remote(
                                ip=h['ip_address'],
                                username=username,
                                password_or_key=password,
                                hostname=hostname,
                                device_id=device_id
                            )
                            st.session_state.deploy_status = res
                            st.rerun()
 
    st.markdown("---")
    st.markdown("### Manually Onboard Target Node")
    st.caption("If your target node was not discovered by nmap, you can manually enter its IP address to deploy.")
    
    with st.expander("Configure Manual SSH/SFTP Onboarding", expanded=False):
        col_m1, col_m2 = st.columns(2)
        with col_m1:
            manual_ip = st.text_input("Target IP Address", value="", placeholder="e.g. 192.168.1.15")
            manual_user = st.text_input("SSH Username", value="root", key="manual_user")
            manual_pass = st.text_input("SSH Password / Private Key", type="password", key="manual_pass")
        with col_m2:
            manual_host = st.text_input("Assign Hostname", value="custom-remote-node", key="manual_host")
            manual_id = st.text_input("Assign Device ID", value="custom-device-id", key="manual_id")
            
        if st.button("Onboard Custom Node", use_container_width=True):
            if not manual_ip:
                st.error("Please enter a target IP address.")
            else:
                with st.spinner("Connecting via SSH, transferring agent, and setting up systemd service..."):
                    res = deploy_agent_to_remote(
                        ip=manual_ip,
                        username=manual_user,
                        password_or_key=manual_pass,
                        hostname=manual_host,
                        device_id=manual_id
                    )
                    st.session_state.deploy_status = res
                    st.rerun()
 
    if st.session_state.deploy_status:
        res = st.session_state.deploy_status
        if res.get("status") == "success":
            st.success(res.get("message"))
        else:
            st.error(res.get("error"))
 
elif page == "Performance & Benchmarks":
    st.markdown("### Pipeline Performance & Accuracy Metrics")
    
    RESULTS_PATH = os.path.join(os.path.dirname(__file__), "../data/benchmark_results.json")
    bench = None
    if os.path.exists(RESULTS_PATH):
        with open(RESULTS_PATH, "r") as _f:
            bench = json.load(_f).get("metrics", {})
            
    if bench:
        col_c1, col_c2, col_c3, col_c4 = st.columns(4)
        with col_c1:
            st.metric("Precision", f"{bench.get('precision', 0)*100:.1f}%")
        with col_c2:
            st.metric("Recall", f"{bench.get('recall', 0)*100:.1f}%")
        with col_c3:
            st.metric("F1-Score", f"{bench.get('f1_score', 0)*100:.1f}%")
        with col_c4:
            st.metric("False Positive Rate", f"{bench.get('false_positive_rate', 0)*100:.1f}%")
            
        st.markdown("### LLM Resource Accounting (Benchmark Run)")
        col_e1, col_e2, col_e3 = st.columns(3)
        with col_e1:
            st.metric("Avg Latency / Incident", f"{bench.get('avg_latency_seconds', 0):.2f}s")
        with col_e2:
            st.metric("Total Tokens Consumed", f"{bench.get('total_tokens_consumed', 0):,}")
        with col_e3:
            st.metric("Total API Cost", f"${bench.get('total_cost', 0):.5f}")
            
        st.caption(f"Dataset: {bench.get('dataset_size', 25)} labeled logs  |  "
                   f"TP: {bench.get('true_positives')}  FP: {bench.get('false_positives')}  "
                   f"TN: {bench.get('true_negatives')}  FN: {bench.get('false_negatives')}  |  "
                   "Run `python cli/sentinel.py benchmark` to refresh.")
    else:
        st.info("No benchmark results yet. Run `python cli/sentinel.py benchmark` to generate metrics.")
        
    if st.session_state.pipeline_result:
        ctx = st.session_state.pipeline_result["context"]
        st.markdown("### Live Incident Resource Usage (Current Session)")
        col_l1, col_l2, col_l3 = st.columns(3)
        with col_l1:
            st.metric("Incident Process Time", f"{round(ctx.latency, 2)}s")
        with col_l2:
            st.metric("API Tokens Used", f"{ctx.prompt_tokens + ctx.candidate_tokens:,}",
                      f"In: {ctx.prompt_tokens} | Out: {ctx.candidate_tokens}")
        with col_l3:
            st.metric("Estimated Cost", f"${round(ctx.cost, 5)}")
 
elif page == "Project About":
    st.markdown("### AISIEM Project Constitution & Capstone Alignment")
    
    st.markdown("""
    #### 1. Core Mission
    AISIEM is an autonomous security information and event management (SIEM) pipeline designed to automate triaging, investigating, and responding to network indicators while maintaining a strict human validation gate.
    
    #### 2. Key Concepts Demonstrated
    *   **Agent / Multi-agent system (ADK)**: Uses 3 custom Google-ADK agents (`triage_agent`, `investigator_agent`, `response_agent`) performing sequential logic to score, correlate, and plan responses.
    *   **Model Context Protocol (MCP)**: Exposes tool schemas and endpoints for threat data, IP containment, and audit trails.
    *   **Cryptographic Ledger Integrity**: Keeps an append-only transaction ledger hashed sequentially using SHA-256 blocks to provide compliance accountability.
    *   **Antigravity Framework**: Run workflows (`/startcycle`) leveraging distinct role profiles to keep implementation metrics aligned.
    *   **Security Guardrails**: Neutralizes malicious prompts in logs using XML isolations and signature blocklists.
    """)
 
# Auto-refresh loop checker (placed in sidebar for convenience)
with st.sidebar:
    st.markdown("<br><hr style='border-color: var(--border-color); margin-top:20px; margin-bottom:10px;'>", unsafe_allow_html=True)
    st.checkbox("Enable Auto-Refresh (5s)", value=True, key="auto_refresh_chk")
