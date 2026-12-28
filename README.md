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
