import threading
import paramiko
from logger import log_event
from intel import enrich_ip_metadata

class ParamikoSSHServer(paramiko.ServerInterface):
    def __init__(self, client_ip):
        self.client_ip = client_ip
        self.event = threading.Event()

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == 'session' else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_auth_password(self, username, password):
        # Run threat intel enrichment in background during brute force tracking
        intel = enrich_ip_metadata(self.client_ip)
        
        log_event(
            attacker_ip=self.client_ip,
            target_port=22,
            service_name="SSH",
            event_type="CREDENTIAL_PROBE",
            details={
                "username": username, 
                "password": password,
                "geo_country": intel["country"],
                "geo_city": intel["city"],
                "geo_isp": intel["isp"]
            }
        )
        return paramiko.AUTH_SUCCESSFUL

    def get_allowed_auths(self, username):
        return 'password'

    def check_channel_shell_request(self, channel):
        self.event.set()
        return True

    def check_channel_pty_request(self, *args, **kwargs):
        return True

def handle_ssh_shell(channel, client_ip):
    try:
        channel.send("\r\nWelcome to Ubuntu 22.04.2 LTS (GNU/Linux 5.15.0-72-generic x86_64)\r\n\r\n")
        while True:
            channel.send("root@ubuntu-server:~# ")
            command_buffer = ""
            while True:
                char = channel.recv(1).decode('utf-8', errors='ignore')
                if not char: return
                if char in ['\r', '\n']:
                    channel.send("\r\n")
                    break
                elif ord(char) == 127:
                    if len(command_buffer) > 0:
                        command_buffer = command_buffer[:-1]
                        channel.send("\b \b")
                else:
                    command_buffer += char
                    channel.send(char)

            cmd = command_buffer.strip()
            if not cmd: continue

            intel = enrich_ip_metadata(client_ip)
            log_event(
                attacker_ip=client_ip,
                target_port=22,
                service_name="SSH",
                event_type="COMMAND_EXECUTION",
                details={"command": cmd, "geo_country": intel["country"]}
            )

            if cmd in ["exit", "logout"]:
                break
            elif cmd in ["ls", "dir"]:
                channel.send("backups  configs  docker-compose.yml  logs\r\n")
            elif cmd == "whoami":
                channel.send("root\r\n")
            else:
                channel.send(f"bash: {cmd}: command not found\r\n")
    except Exception:
        pass
    finally:
        channel.close()

def start_ssh_service(client_socket, client_ip):
    try:
        transport = paramiko.Transport(client_socket)
        host_key = paramiko.RSAKey(filename="data/server.key")
        transport.add_server_key(host_key)
        ssh_server = ParamikoSSHServer(client_ip)
        
        transport.start_server(server=ssh_server)
        channel = transport.accept(20)
        if channel is not None:
            ssh_server.event.wait(10)
            handle_ssh_shell(channel, client_ip)
    except Exception:
        pass