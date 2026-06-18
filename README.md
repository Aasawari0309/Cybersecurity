# 🎯 SilentSnare: Multi-Port Honeypot & Threat Intel Analytics Dashboard

SilentSnare is a lightweight, medium-interaction multi-port honeypot engineered to trap, analyze, and map automated network probes and malicious traffic. By spinning up mock listeners on **Port 22 (SSH)** and **Port 80 (HTTP)**, it successfully tricks rogue scanners, logs intruder behavior into a thread-safe JSON engine, and visualizes live security metrics on a dynamic frontend web dashboard.

---

## Key Features
**Concurrent Multi-Port Trapping:** Built using low-level Python `socket` API with asynchronous multi-threading to monitor multiple vectors simultaneously without blocking.
**Emulated SSH Terminal Loop:** Utilizes `Paramiko` to serve a fake Ubuntu interactive shell that captures injected commands, strings, and brute-force user credentials.
**Canary Honeytoken Integration:** Includes strict directory matching logic that catches and triggers high-severity alerts when automated bots attempt to locate sensitive assets like `.env`, `wp-config.php`, or configuration files.
**Real-Time Threat Intelligence Enrichment:** Dynamically calls geographical public registries to trace threat actor source IPs down to their specific Country, City, and Internet Service Provider (ISP).
**Streamlit Monitoring Dashboard:** Transforms flat logs into a beautiful Security Operations Center (SOC) interactive monitoring panel displaying threat distributions, timelines, and anomaly spikes.
**Offline Attack Traffic Simulator:** Built-in modular traffic injector to fire mock brute-force requests and headers to immediately demonstrate validation loops locally.


## Project Architecture (Clean Flat Layout)
```text
silentsnare-honeypot/
├── main.py               # Master TCP socket orchestrator & thread distributor
├── ssh_service.py        # Mock interactive SSH shell loop (Paramiko interface)
├── http_service.py       # Mock web gateway engine parsing client request strings
├── logger.py             # Thread-safe JSON file logging array subsystem
├── intel.py              # Geolocation API metadata lookup wrapper
├── canary.py             # Honeytoken traversal match evaluator & severity flagger
├── app.py                # Streamlit UI analytics dashboard
├── simulate_attacks.py   # Automated threat injector for sandbox traffic generation
├── requirements.txt      # Core system dependency specifications
└── .gitignore            # Security filter ensuring local keys & databases are not exposed
```

##  Installation & Setup Sequence

Run these initial environment setup commands sequentially in your terminal to prepare the honeypot:

### 1. Initialize Virtual Environment & Install Dependencies
Ensure you are running Python 3.10+ within a dedicated virtual environment:
```bash
# Activate your virtual environment (Windows PowerShell example)
.\venv\Scripts\Activate.ps1

# Install required framework packages
pip install -r requirements.txt
```
### 2.Generate the Cryptographic Host Identity Key (server.key)
The mock SSH module requires a host signature key file to negotiate initial client handshakes safely inside the sandbox. Run this one-liner command to automatically generate your server.key in your root folder:

```bash
python -c "import paramiko; key = paramiko.RSAKey.generate(2048); key.write_private_key_file('server.key')"
```
## Execution Workflow

To see the system run completely, open or split your terminal panel into three concurrent windows with your virtual environment (venv) activated in each:

### Step 1: Start the Core Honeypot Trap (Terminal 1)
Boot up the main socket framework to claim your local network ports and start listening for hackers:
```bash
python main.py
```
Console output will display:
```
[*] Launching Flat SilentSnare Honeypot...
[+] SilentSnare Listening on Port: 22
[+] SilentSnare Listening on Port: 80

```
### Step 2: Launch the Analytics Web Panel (Terminal 2)
In your second terminal window, spin up your front-end monitoring web dashboard:
```bash
streamlit run app.py
```
The default web browser will instantly pop open to http://localhost:8501 showing the live monitoring dashboard layout

### Step 3: Inject Simulated Attack Traffic (Terminal 3)
In your third terminal window, execute the sandbox simulator engine to fire automated brute-forces and malicious directory traversals directly into your traps:
```bash
python simulate_attacks.py
```
## Logging Schema Representation
All intercepted events are saved as standardized event logs inside honeypot_activity.json
```json
[
    {
        "timestamp": "2026-06-18T15:27:10.242765",
        "attacker_ip": "185.220.101.5",
        "target_port": 80,
        "service_emulated": "HTTP",
        "event_type": "CANARY_TRIGGER",
        "payload_details": {
            "request_line": "GET /.env HTTP/1.1",
            "geo_country": "Germany",
            "geo_city": "Berlin",
            "geo_isp": "M2-Torpedo-Node",
            "canary_alert": {
                "is_canary_triggered": true,
                "severity": "CRITICAL",
                "token_name": "Fake System File Exposure: /.env"
            }
        }
    }
]
```
## Safe Termination Procedure
To securely tear down your active server loops and cleanly release network allocations:
### 1. Focus your cursor on your active terminal tabs.
### 2. Press Ctrl + C on your keyboard to force a keyboard interrupt loop close.
### 3. Type exit or click the trash-can icon to purge inactive terminal windows safely.


