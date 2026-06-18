import sys
import datetime
import json
import threading
from pathlib import Path

LOG_DIR = Path("data")
LOG_DIR.mkdir(exist_ok=True)
LOG_FILE = LOG_DIR / "honeypot_activity.json"

log_lock = threading.Lock()

def initialize_log_file():
    if not LOG_FILE.exists():
        with open(LOG_FILE, "w") as f:
            json.dump([], f)

def log_event(attacker_ip, target_port, service_name, event_type, details):
    initialize_log_file()

    log_entry = {
        "timestamp": datetime.datetime.now().isoformat(),
        "attacker_ip": attacker_ip,
        "target_port": target_port,
        "service_emulated": service_name,
        "event_type": event_type,
        "payload_details": details
    }

    with log_lock:
        try:
            with open(LOG_FILE, "r+") as f:
                try:
                    current_data = json.load(f)
                except json.JSONDecodeError:
                    current_data = []
                
                current_data.append(log_entry)
                f.seek(0)
                json.dump(current_data, f, indent=4)
                f.truncate()
        except Exception as e:
            sys.stderr.write(f"[-] Logging Framework Error: {str(e)}\n")