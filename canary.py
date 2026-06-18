def check_canary_token(requested_path):
    """Checks if an incoming web request targeted a high-severity canary asset."""
    # Hidden honeytoken paths specifically designed to trap automated crawlers
    canary_paths = ["/wp-config.php", "/.env", "/backup.sql", "/aws/credentials"]
    
    if requested_path in canary_paths:
        return {
            "is_canary_triggered": True,
            "severity": "CRITICAL",
            "token_name": f"Fake System File Exposure: {requested_path}"
        }
    return {"is_canary_triggered": False, "severity": "LOW"}