import ipaddress
import json
import os
import time
from dotenv import load_dotenv
import requests

load_dotenv()

ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY")
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")

EVE_LOG = "/var/log/suricata/eve.json"
OUTPUT_LOG = "/var/log/suricata/enriched_alerts.json"

ip_cache = {}


def is_private_ip(ip_str):
    try:
        return ipaddress.ip_address(ip_str).is_private
    except ValueError:
        return True


def query_abuseipdb(ip_str):
    if not ABUSEIPDB_API_KEY:
        return {}
    url = "https://api.abuseipdb.com/api/v2/check"
    headers = {"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"}
    params = {"ipAddress": ip_str, "maxAgeInDays": 90}
    try:
        resp = requests.get(url, headers=headers, params=params, timeout=10)
        if resp.status_code == 200:
            data = resp.json().get("data", {})
            return {
                "abuse_confidence_score": data.get("abuseConfidenceScore", 0),
                "country_code": data.get("countryCode", "N/A"),
                "isp": data.get("isp", "N/A"),
                "total_reports": data.get("totalReports", 0),
            }
    except requests.RequestException:
        pass
    return {}


def query_virustotal(ip_str):
    if not VIRUSTOTAL_API_KEY:
        return {}
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip_str}"
    headers = {"x-apikey": VIRUSTOTAL_API_KEY}
    try:
        resp = requests.get(url, headers=headers, timeout=10)
        if resp.status_code == 200:
            stats = (
                resp.json()
                .get("data", {})
                .get("attributes", {})
                .get("last_analysis_stats", {})
            )
            return {
                "vt_malicious": stats.get("malicious", 0),
                "vt_suspicious": stats.get("suspicious", 0),
                "vt_harmless": stats.get("harmless", 0),
            }
    except requests.RequestException:
        pass
    return {}


def enrich_ip(ip_str):
    if is_private_ip(ip_str):
        return {
            "abuse_confidence_score": 0,
            "vt_malicious": 0,
            "country_code": "LAN",
            "threat_source": "internal_private_ip",
        }
    if ip_str in ip_cache:
        return ip_cache[ip_str]

    intel = {}
    sources = []

    abuse = query_abuseipdb(ip_str)
    if abuse:
        intel.update(abuse)
        sources.append("AbuseIPDB")

    vt = query_virustotal(ip_str)
    if vt:
        intel.update(vt)
        sources.append("VirusTotal")

    intel["threat_source"] = " + ".join(sources) if sources else "none"
    ip_cache[ip_str] = intel
    return intel


def main():
    print("[*] Suricata Threat Intel Enricher started (AbuseIPDB + VirusTotal)")
    print(f"[*] Watching: {EVE_LOG}")
    print(f"[*] Writing to: {OUTPUT_LOG}")

    with open(EVE_LOG, "r") as infile, open(OUTPUT_LOG, "a") as outfile:
        infile.seek(0, os.SEEK_END)
        while True:
            line = infile.readline()
            if not line:
                time.sleep(0.5)
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue

            if event.get("event_type") != "alert":
                continue

            src_ip = event.get("src_ip", "")
            intel = enrich_ip(src_ip)
            event["threat_intel"] = intel

            outfile.write(json.dumps(event) + "\n")
            outfile.flush()

            sig = event.get("alert", {}).get("signature", "Unknown")
            print(
                f"[+] Enriched alert: {src_ip} | {sig} | "
                f"Abuse: {intel.get('abuse_confidence_score', 0)}% | "
                f"VT Malicious: {intel.get('vt_malicious', 0)} | "
                f"Source: {intel.get('threat_source')}"
            )


if __name__ == "__main__":
    main()
