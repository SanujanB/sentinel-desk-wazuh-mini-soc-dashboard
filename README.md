# Sentinel Desk – Wazuh Mini SOC Dashboard

Sentinel Desk is a lightweight, browser-based Mini SOC dashboard built to visualize security alerts exported from a Wazuh Manager.

This project demonstrates security alert monitoring concepts, alert triage, severity classification, endpoint filtering, and MITRE ATT&CK mapping using a custom dashboard.

> **Important:** Sentinel Desk is a custom dashboard built from exported Wazuh alert data. It is not the official Wazuh Dashboard and does not replace the Wazuh Manager, Wazuh Indexer, alert detection engine, or full SOC investigation workflow.

## Features

- Alert summary with total alerts, high-severity alerts, endpoints, and MITRE techniques
- Alert activity timeline and severity distribution
- Search by rule, host, user, process, file, or MITRE technique ID
- Filter alerts by severity and endpoint
- Inspect individual alert details
- View process, parent process, command-line, user, event ID, and MITRE information when available
- MITRE ATT&CK technique coverage
- Lightweight static dashboard with no database required

## Technology Stack

- Wazuh Manager and Wazuh Agent
- Windows Security Events and Sysmon telemetry
- Python 3
- HTML, CSS, and JavaScript
- MITRE ATT&CK framework
- Windows and Ubuntu Linux lab environments

## Lab Architecture

The intended lab architecture is:

```text
Windows Endpoint
    |
    | Windows Security Events / Sysmon
    v
Wazuh Agent
    |
    v
Ubuntu Wazuh Manager
    |
    v
/var/ossec/logs/alerts/alerts.json
    |
    | Copy exported alert file
    v
~/alerts.json
    |
    v
extract_alerts.py
    |
    v
data.js
    |
    | Review and sanitize before publication
    v
data.public.js
    |
    v
Browser: Sentinel Desk Dashboard
```

## Requirements

- An existing Wazuh Manager with exported alert data
- Python 3 for running the alert exporter
- A modern web browser
- Windows or Linux environment for viewing the dashboard

## Dashboard Setup

1. Open the project folder on your computer.
2. Make sure `index.html`, `app.js`, `styles.css`, and `data.public.js` are in the same folder.
3. Open `index.html` in a browser.

If local JavaScript loading is blocked, open PowerShell or a terminal in the project folder and run:

```bash
python -m http.server 8000
```

Then visit:

`http://localhost:8000`

## Alert Exporter Workflow

The Python exporter reads an input file named `alerts.json` from the user's home directory:

`~/alerts.json`

It writes the generated `data.js` file into the project folder and exports up to 3,000 alerts.

On the Ubuntu Wazuh Manager, the source alert file is:

`/var/ossec/logs/alerts/alerts.json`

Copy the required alert data to the home directory before running the exporter. For example:

```bash
sudo cp /var/ossec/logs/alerts/alerts.json "$HOME/alerts.json"
sudo chown "$USER":"$(id -gn)" "$HOME/alerts.json"
```

Then run the exporter from the project directory:

```bash
python3 extract_alerts.py
```

Review and sanitize the generated data before using it in a public repository. The dashboard currently uses `data.public.js`, a reviewed public dataset.

## Current Dataset

- Total historical alerts: 927
- Data source: exported Wazuh alert records
- Dashboard mode: static, read-only visualization
- The displayed dataset is historical and does not represent a live alert stream.

## Screenshots

### 1. Dashboard Overview
![Dashboard Overview](docs/screenshots/01-overview.png)

### 2. Alert Queue
![Alert Queue](docs/screenshots/02-alert-queue.png)

### 3. Alert Details
![Alert Details](docs/screenshots/03-alert-details.png)

### 4. MITRE ATT&CK Coverage
![MITRE ATT&CK Coverage](docs/screenshots/04-mitre-coverage.png)

All screenshots were captured from the running dashboard using the reviewed public dataset.
## Known Limitations

- Read-only visualization of exported JSON alert data
- No live streaming
- No authentication or role-based access control
- No alert acknowledgement or case management
- Not a replacement for the official Wazuh Dashboard
- Displays only the fields extracted by the exporter
- MITRE technique mappings should be validated before final analyst conclusions

## Learning Outcomes

This project demonstrates practical learning in:

- Wazuh alert monitoring and review
- Windows Security Event and Sysmon telemetry
- Security alert triage and severity classification
- Endpoint and event filtering
- MITRE ATT&CK technique mapping
- Basic Python data extraction and sanitization
- Recognizing possible false positives and interpreting process activity

## Project Structure

```text
sentinel-desk/
├── README.md
├── extract_alerts.py
├── app.js
├── index.html
├── styles.css
├── data.public.js
└── docs/
    └── screenshots/
```

## Security Note

Never commit raw `alerts.json`, `data.js`, backup files, or unreviewed alert exports to a public repository.

Alert records can contain usernames, machine names, internal paths, IP addresses, command lines, and other operational details. Always review and sanitize exported data before publishing it.

## Disclaimer

This project is intended for educational purposes and controlled lab environments. It is a custom visualization tool, not a production SOC platform.

## 🌐 Live Demo

[View Sentinel Desk – Live Dashboard](https://sanujanb.github.io/sentinel-desk-wazuh-mini-soc-dashboard/)
