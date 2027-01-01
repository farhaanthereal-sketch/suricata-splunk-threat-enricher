## Architecture

*(Planned Architecture — In Progress)*

```mermaid
flowchart LR
    subgraph Traffic ["Traffic & Network Monitoring"]
        K["Kali Linux VM<br/>(Scans & Test Traffic)"]
        S["Suricata IDS<br/>(Ubuntu Server - vmtest)"]
        EVE["eve.json<br/>(Raw JSON Alerts)"]
    end

    subgraph Enrichment ["Python Enrichment Engine"]
        PY["suricata-splunk-threat-enricher<br/>(Parser & Local Cache)"]
        AB["AbuseIPDB API<br/>(IP Reputation Score)"]
        VT["VirusTotal API<br/>(Threat Intel & Indicators)"]
        OUT["enriched_alerts.json"]
    end

    subgraph SIEM ["SIEM & Analyst Triage"]
        SP["Splunk Enterprise<br/>(Log Ingestion & Indexing)"]
        DB["Splunk Dashboard<br/>(High-Risk IP & Alert View)"]
    end

    K -->|"Network Traffic"| S
    S -->|"Writes Alerts"| EVE
    EVE -->|"Reads IPs"| PY
    PY <-->|"API Lookup"| AB
    PY <-->|"API Lookup"| VT
    PY -->|"Writes Enriched Logs"| OUT
    OUT -->|"Ingests"| SP
    SP --> DB
```

# Suricata + Splunk Threat Intelligence Enricher

A real-time SOC detection and enrichment pipeline built in a VirtualBox home lab. It monitors Suricata IDS alerts (`eve.json`), automatically enriches public source IPs with **AbuseIPDB** and **VirusTotal** threat intelligence (with in-memory caching and private LAN filtering), and streams structured JSON alerts into **Splunk Enterprise** for live triage.

---

## Screenshots

### Splunk SOC Dashboard (AbuseIPDB + VirusTotal Enrichment)
![Splunk Threat Intel Dashboard](screenshots/splunk-dashboard.png)

### Live Threat Enricher Terminal Output
![Enricher Live Output](screenshots/enricher-live-terminal.png)

---

## Architecture

```
Suricata IDS (/var/log/suricata/eve.json)
        │
        ▼
Python Enricher (enricher.py)
  ├─ Filters private RFC1918 lab IPs (192.168.x.x, 10.x.x.x)
  ├─ Queries AbuseIPDB (abuse score, country, ISP, total reports)
  ├─ Queries VirusTotal (malicious/suspicious/harmless engine counts)
  └─ Caches results in memory to conserve API rate limits
        │
        ▼
Enriched JSON Logs (/var/log/suricata/enriched_alerts.json)
        │
        ▼
Splunk Enterprise ("Suricata Threat Intel SOC Dashboard")
```

---

## Key Features

- **Real-Time Alert Tailing:** Continuously monitors `/var/log/suricata/eve.json` for new IDS alerts.
- **Dual Threat Intel Enrichment:** Pulls live reputation scores from both **AbuseIPDB** and **VirusTotal** for public IPs.
- **API Rate-Limit Protection:** In-memory caching prevents redundant lookups for repeated source IPs.
- **Secure Credential Management:** API keys are loaded from a local `.env` file via `python-dotenv` and excluded from version control via `.gitignore`.
- **Splunk Ready:** Writes clean, structured JSON directly to `/var/log/suricata/enriched_alerts.json` for live ingestion and dashboard visualization.

---

## Setup & Usage

### Prerequisites
- Ubuntu VM running **Suricata IDS** and **Splunk Enterprise**
- Python 3 with `requests` and `python-dotenv`:
  ```bash
  sudo apt update && sudo apt install -y python3-dotenv python3-requests
  ```
- Free API keys from [AbuseIPDB](https://www.abuseipdb.com/) and [VirusTotal](https://www.virustotal.com/)

### 1. Configuration
Create a `.env` file in the project root (ignored by `.gitignore`):
```env
ABUSEIPDB_API_KEY=your_abuseipdb_key_here
VIRUSTOTAL_API_KEY=your_virustotal_key_here
```

### 2. Run the Enricher
```bash
sudo python3 enricher.py
```

### 3. Test with a Simulated Public IP Alert
In a second terminal, inject a test Suricata alert into `eve.json`:
```bash
echo '{"timestamp":"2027-01-01T20:49:00.000000+0530","event_type":"alert","src_ip":"1.1.1.1","dest_ip":"192.168.10.10","proto":"TCP","alert":{"signature":"TEST ET SCAN Potential SSH Scan (Public IP Demo)","category":"Attempted Information Leak","severity":2}}' | sudo tee -a /var/log/suricata/eve.json > /dev/null
```

### 4. Splunk Dashboard Query (SPL)
```spl
index=* source="/var/log/suricata/enriched_alerts.json"
| table _time src_ip dest_ip proto alert.signature threat_intel.abuse_confidence_score threat_intel.vt_malicious threat_intel.country_code threat_intel.threat_source
| rename alert.signature as "Alert Signature", threat_intel.abuse_confidence_score as "Abuse Score (%)", threat_intel.vt_malicious as "VT Malicious", threat_intel.country_code as "Country", threat_intel.threat_source as "Intel Source"
| sort - _time
```

---

## Security Notes
- `.env` is excluded via `.gitignore` so API keys are never committed to GitHub.
- Raw lab packet captures and local alert logs are kept out of version control.
