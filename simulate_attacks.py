import socket
import time
import threading

TARGET_HOST = "127.0.0.1"

def simulate_http_attacks():
    """Simulates automated web crawler scans hitting Port 80."""
    print("[*] Launching Simulated HTTP Bot Scans...")
    
    # Attack 1: A normal web request
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.connect((TARGET_HOST, 80))
        s.sendall(b"GET /index.html HTTP/1.1\r\nHost: localhost\r\n\r\n")
        s.close()
        time.sleep(1)
    except Exception as e:
        print(f"[-] HTTP Simulation Error: Is the honeypot running? ({e})")
        return

    # Attack 2: A malicious crawler triggering your Canary Honeytoken (.env file)
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.connect((TARGET_HOST, 80))
        s.sendall(b"GET /.env HTTP/1.1\r\nHost: localhost\r\n\r\n")
        s.close()
        time.sleep(1)
    except Exception:
        pass

def simulate_ssh_bruteforce():
    """Simulates an SSH automated brute-force password cracking attempt on Port 22."""
    print("[*] Launching Simulated SSH Brute-Force Bot...")
    fake_credentials = [("root", "123456"), ("admin", "password"), ("ubnt", "ubnt")]
    
    for username, password in fake_credentials:
        try:
            # We send raw TCP data to simulate socket handshakes
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.connect((TARGET_HOST, 22))
            # Read the honeypot's SSH banner
            s.recv(1024)
            # Send an unstructured payload probe string
            s.sendall(f"SSH_AUTH_ATTEMPT: User={username} Pass={password}\n".encode())
            s.close()
            time.sleep(1)
        except Exception:
            pass

if __name__ == "__main__":
    print("=" * 45)
    print("⚡ SILENTSNARE ATTACK SIMULATOR ENGINE ⚡")
    print("=" * 45)
    print("[*] Starting automated attack traffic loops...")
    
    # Run both simulations concurrently using threads
    t1 = threading.Thread(target=simulate_http_attacks)
    t2 = threading.Thread(target=simulate_ssh_bruteforce)
    
    t1.start()
    t2.start()
    
    t1.join()
    t2.join()
    
    print("\n[+] Done! Check your Streamlit Dashboard or look inside data/honeypot_activity.json to see the tracked events!")