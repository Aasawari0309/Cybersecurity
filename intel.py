import requests

def enrich_ip_metadata(ip_address):
    """Fetches real-time geographical and ISP intelligence for the attacker IP."""
    try:
        # Using a reliable public sandbox GeoIP service
        response = requests.get(f"http://ip-api.com/json/{ip_address}", timeout=3)
        
        # FIXED: Changed response.status_of_code to response.status_code
        if response.status_code == 200:
            data = response.json()
            if data.get("status") == "success":
                return {
                    "country": data.get("country", "Unknown"),
                    "city": data.get("city", "Unknown"),
                    "isp": data.get("isp", "Unknown")
                }
    except Exception:
        pass
    return {"country": "Local/Unknown", "city": "Local/Unknown", "isp": "Local/Unknown"}