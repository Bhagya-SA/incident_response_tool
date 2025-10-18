import os
import re
from datetime import datetime
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer

# Get folder paths relative to script
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_FILE = os.path.join(BASE_DIR, "../logs/sample_log.txt")
PDF_REPORT_FILE = os.path.join(BASE_DIR, "../reports/incident_report.pdf")

# Compliance mapping example
COMPLIANCE_REQUIREMENTS = {
    "PCI_DSS": [
        "logging of failed access attempts",
        "monitor privileged user actions"
    ]
}

def parse_log_line(line):
    """Parse a log line into timestamp, level, and message."""
    match = re.match(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (\w+) (.+)", line)
    if match:
        timestamp_str, level, message = match.groups()
        timestamp = datetime.strptime(timestamp_str, "%Y-%m-%d %H:%M:%S")
        return timestamp, level, message
    return None, None, None

def detect_suspicious_activity(log_lines):
    """Detect suspicious activities in log lines."""
    suspicious = []
    for line in log_lines:
        timestamp, level, message = parse_log_line(line)
        if not timestamp:
            continue

        # Detect failed login
        if "Failed login" in message or "Unauthorized login" in message:
            suspicious.append((timestamp, "Failed Login Attempt", message))
        # Detect privilege escalation
        elif "Privilege escalation" in message:
            suspicious.append((timestamp, "Privilege Escalation", message))
        # Detect other errors
        elif level == "ERROR":
            suspicious.append((timestamp, "Error", message))
    return suspicious

def generate_pdf_report(suspicious_activities):
    """Generate audit-ready PDF incident report."""
    os.makedirs(os.path.dirname(PDF_REPORT_FILE), exist_ok=True)

    doc = SimpleDocTemplate(PDF_REPORT_FILE, pagesize=A4)
    styles = getSampleStyleSheet()
    story = []

    # Title
    story.append(Paragraph("Incident Response & Audit Log Report", styles['Title']))
    story.append(Spacer(1, 12))

    # Generated timestamp
    story.append(Paragraph(f"Generated on: {datetime.now()}", styles['Normal']))
    story.append(Paragraph("Compliance Reference: PCI DSS", styles['Normal']))
    story.append(Spacer(1, 12))

    if not suspicious_activities:
        story.append(Paragraph("No suspicious activity detected.", styles['Normal']))
    else:
        for idx, (timestamp, activity_type, message) in enumerate(suspicious_activities, 1):
            story.append(Paragraph(f"{idx}. [{timestamp}] {activity_type}", styles['Heading4']))
            story.append(Paragraph(f"Details: {message}", styles['Normal']))
            story.append(Spacer(1, 6))

    story.append(Spacer(1, 12))
    story.append(Paragraph("=== End of Report ===", styles['Normal']))

    doc.build(story)
    print(f"PDF report generated: {PDF_REPORT_FILE}")

def main():
    # Read log file
    with open(LOG_FILE, "r") as f:
        log_lines = f.readlines()

    # Detect suspicious activities
    suspicious_activities = detect_suspicious_activity(log_lines)

    # Generate PDF report
    generate_pdf_report(suspicious_activities)

if __name__ == "__main__":
    main()
