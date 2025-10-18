# Incident Response & Audit Log Analyzer

## Objective
This tool analyzes system logs to detect suspicious activity and generate audit-ready incident reports.

## Features
- Parses logs for failed login attempts, privilege escalations, and errors
- Maps findings to PCI DSS compliance requirements
- Generates audit-ready report in `reports/incident_report.txt`

## Usage
1. Place logs in the `logs/` folder.
2. Run the script:
```bash
python scripts/log_analyzer.py
