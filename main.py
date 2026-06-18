import socket
import sys
import threading
import time
from logger import log_event
from ssh_service import start_ssh_service
from http_service import start_http_service

class Silentsnare:
    def __init__(self, bind_ip="0.0.0.0", ports=None):
        self.bind_ip = bind_ip
        self.ports = ports or [22, 80]

    def process_connection(self, client_socket, client_ip, target_port):
        log_event(
            attacker_ip=client_ip,
            target_port=target_port,
            service_name=f"PORT_{target_port}",
            event_type="CONNECTION_ESTABLISHED",
            details={"message": "Raw incoming network connection mapped."}
        )
        try:
            if target_port == 22:
                start_ssh_service(client_socket, client_ip)
            elif target_port == 80:
                start_http_service(client_socket, client_ip)
            else:
                client_socket.close()
        except Exception as e:
            client_socket.close()

    def listen_on_port(self, port):
        try:
            server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server_socket.bind((self.bind_ip, port))
            server_socket.listen(100)
            print(f"[+] SilentSnare Listening on Port: {port}")
            
            while True:
                client_conn, client_addr = server_socket.accept()
                worker_thread = threading.Thread(
                    target=self.process_connection,
                    args=(client_conn, client_addr[0], port)
                )
                worker_thread.daemon = True
                worker_thread.start()
        except Exception as e:
            sys.stderr.write(f"[-] Critical Error on Port {port}: {str(e)}\n")

    def run(self):
        print("[*] Launching SilentSnare Multi-Port Trap Architecture...")
        for port in self.ports:
            t = threading.Thread(target=self.listen_on_port, args=(port,))
            t.daemon = True
            t.start()
        try:
            while True: time.sleep(1)
        except KeyboardInterrupt:
            print("\n[-] SilentSnare shutting down.")

if __name__ == "__main__":
    # Bound to local safe loop interface for testing environment safety
    honeypot = Silentsnare(bind_ip="127.0.0.1")
    honeypot.run()