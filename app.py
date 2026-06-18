import streamlit as st
import json
import pandas as pd
from pathlib import Path

st.set_page_config(page_title="SilentSnare Dashboard", layout="wide")
st.title("🎯 SilentSnare Honeypot Security Dashboard")

# Look for logs right here in the flat root folder
log_path = Path("data/honeypot_activity.json")

if not log_path.exists():
    st.info("Waiting for incoming attack traffic... Run main.py and simulate_attacks.py first.")
else:
    with open(log_path, 'r') as f:
        try: data = json.load(f)
        except json.JSONDecodeError: data = []

    if data:
        df = pd.DataFrame(data)
        m1, m2, m3 = st.columns(3)
        m1.metric("Total Intercepted Incidents", len(df))
        m2.metric("Unique Threat Attacker IPs", df['attacker_ip'].nunique())
        m3.metric("Critical Canary Alerts", len(df[df['event_type'] == 'CANARY_TRIGGER']))
        
        st.subheader("🔥 Live Threat Log Timeline")
        st.dataframe(df.sort_values(by="timestamp", ascending=False), use_container_width=True)
    else:
        st.warning("No network probes logged yet.")