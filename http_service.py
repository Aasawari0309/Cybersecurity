from logger import log_event
from intel import enrich_ip_metadata
from canary import check_canary_token
from pathlib import Path

def start_http_service(client_socket, client_ip):
    try:
        request_data = client_socket.recv(2048).decode('utf-8', errors='ignore')
        if not request_data:
            return

        lines = request_data.split("\r\n")
        request_line = lines[0] if lines else "UNKNOWN HTTP/1.1"
        
        # Extract the endpoint path requested (e.g. /wp-admin)
        parts = request_line.split(" ")
        requested_path = parts[1] if len(parts) > 1 else "/"

        # Evaluate if the scanner hit a custom canary trap
        canary_report = check_canary_token(requested_path)
        intel = enrich_ip_metadata(client_ip)

        log_event(
            attacker_ip=client_ip,
            target_port=80,
            service_name="HTTP",
            event_type="CANARY_TRIGGER" if canary_report["is_canary_triggered"] else "WEB_REQUEST",
            details={
                "request_line": request_line,
                "geo_country": intel["country"],
                "geo_isp": intel["isp"],
                "canary_alert": canary_report
            }
        )

        # Serve out the template page or a default router fallback
        template_file = Path("templates/login.html")
        if template_file.exists():
            html_content = template_file.read_text(encoding='utf-8')
        else:
            html_content = "<html><body><h1>Router Admin Panel</h1><form><input type='text'/><input type='password'/></form></body></html>"

        http_response = (
            "HTTP/1.1 200 OK\r\n"
            "Server: MicroTik RouterOS\r\n"
            "Content-Type: text/html; charset=UTF-8\r\n"
            f"Content-Length: {len(html_content)}\r\n"
            "Connection: close\r\n\r\n" + html_content
        )
        client_socket.sendall(http_response.encode('utf-8'))
    except Exception:
        pass
    finally:
        client_socket.close()