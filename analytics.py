import datetime
import json
from pathlib import Path

def analyze_logs(log_file="data/honeypot_activity.json"):
    file_path = Path(log_file)
    if not file_path.exists():
        print(f"[-] No logs found at {log_file} to analyze yet.")
        return

    ip_analysis = {}
    port_analysis = {}
    hourly_attacks = {}
    data_patterns = {}
    attack_timeline = []  

    with open(file_path, 'r') as f:
        try:
            activities = json.load(f)
        except json.JSONDecodeError:
            print("[-] Error: Log file is empty or corrupted.")
            return

    for activity in activities:
        try:
            timestamp = datetime.datetime.fromisoformat(activity['timestamp'])
            ip = activity['attacker_ip']
            port = activity['target_port']
            
            details = activity.get('payload_details', {})
            data = str(details.get('command', details.get('request_line', activity['event_type'])))

            if ip not in ip_analysis:
                ip_analysis[ip] = {
                    'total_attempts': 0,
                    'first_seen': timestamp,
                    'last_seen': timestamp,
                    'targeted_ports': set(),
                    'unique_payloads': set()
                }
            
            ip_analysis[ip]['total_attempts'] += 1
            ip_analysis[ip]['last_seen'] = timestamp
            ip_analysis[ip]['targeted_ports'].add(port)
            ip_analysis[ip]['unique_payloads'].add(data.strip())

            hour = timestamp.hour
            hourly_attacks[hour] = hourly_attacks.get(hour, 0) + 1

            if port not in port_analysis:
                port_analysis[port] = {
                    'total_attempts': 0,
                    'unique_ips': set(),
                    'unique_payloads': set()
                }
            port_analysis[port]['total_attempts'] += 1
            port_analysis[port]['unique_ips'].add(ip)
            port_analysis[port]['unique_payloads'].add(data.strip())

            if data.strip():
                data_patterns[data.strip()] = data_patterns.get(data.strip(), 0) + 1
            
            attack_timeline.append({
                'timestamp': timestamp.isoformat(),
                'ip': ip,
                'port': port
            })
        except Exception:
            continue

    print("\n" + "="*40)
    print("=== SILENTSNARE CORE ANALYSIS REPORT ===")
    print("="*40)

    if not ip_analysis:
        print("\n[*] No threat incidents recorded in database loops yet.")
        return

    print("\n[+] Top 10 Most Active Malicious Actors:")
    sorted_ips = sorted(ip_analysis.items(), key=lambda x: x[1]['total_attempts'], reverse=True)[:10]
    for ip, stats in sorted_ips:
        duration = stats['last_seen'] - stats['first_seen']
        print(f"\nIP: {ip}\n ├── Total Attempts: {stats['total_attempts']}\n ├── Active Duration: {duration}\n ├── Unique Ports Targeted: {len(stats['targeted_ports'])}")

    print("\nPort Targeting Analysis:")
    sorted_ports = sorted(port_analysis.items(), key=lambda x: x[1]['total_attempts'], reverse=True)
    for port, stats in sorted_ports:
        print(f" └── Port {port}: Total Attempts = {stats['total_attempts']} | Unique Attackers = {len(stats['unique_ips'])}")

    print("\nHourly Attack Distribution:")
    for hour in sorted(hourly_attacks.keys()):
        print(f" └── Hour {hour:02d}:00 -> {hourly_attacks[hour]} attempts")

    print("\nAttacker Sophistication Analysis:")
    for ip, stats in sorted_ips:
        sophistication_score = (len(stats['targeted_ports']) * 0.4) + (len(stats['unique_payloads']) * 0.6)
        print(f" └── IP {ip}: Core Sophistication Score -> {sophistication_score:.2f}")