"""
Alert Notifications Module for N45 IDS
Supports Email (SMTP) and Webhooks (Slack, Discord, Teams, Generic)
"""

import smtplib
import json
import threading
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime
from typing import Dict, List, Optional
import urllib.request
import urllib.error

from config_loader import config


class NotificationManager:
    """Manages alert notifications via email and webhooks"""

    def __init__(self):
        self.enabled = config.get('notifications.enabled', False)
        self.notify_on = config.get('notifications.notify_on', ['critical', 'high'])

    def should_notify(self, severity: str) -> bool:
        """Check if notification should be sent for this severity"""
        return self.enabled and severity.lower() in [s.lower() for s in self.notify_on]

    def send_alert(self, alert: Dict, async_send: bool = True):
        """Send alert notification via configured channels"""
        if not self.should_notify(alert.get('severity', '')):
            return

        if async_send:
            # Send in background thread to not block main flow
            thread = threading.Thread(target=self._send_all, args=(alert,))
            thread.daemon = True
            thread.start()
        else:
            self._send_all(alert)

    def _send_all(self, alert: Dict):
        """Send via all enabled channels"""
        # Email
        if config.get('notifications.email.enabled', False):
            try:
                self._send_email(alert)
            except Exception as e:
                print(f"[NOTIFY] Email failed: {e}")

        # Webhook
        if config.get('notifications.webhook.enabled', False):
            try:
                self._send_webhook(alert)
            except Exception as e:
                print(f"[NOTIFY] Webhook failed: {e}")

    def _send_email(self, alert: Dict):
        """Send email notification"""
        email_config = config.get_section('notifications').get('email', {})

        smtp_server = email_config.get('smtp_server')
        smtp_port = email_config.get('smtp_port', 587)
        use_tls = email_config.get('use_tls', True)
        username = email_config.get('username')
        password = email_config.get('password')
        from_addr = email_config.get('from_address')
        to_addrs = email_config.get('to_addresses', [])

        if not all([smtp_server, username, password, from_addr, to_addrs]):
            print("[NOTIFY] Email not configured properly")
            return

        # Create message
        msg = MIMEMultipart('alternative')
        msg['Subject'] = f"[N45 IDS] {alert['severity'].upper()} Alert: {alert.get('title', 'Security Alert')}"
        msg['From'] = from_addr
        msg['To'] = ', '.join(to_addrs)

        # Plain text version
        text_content = self._format_alert_text(alert)

        # HTML version
        html_content = self._format_alert_html(alert)

        msg.attach(MIMEText(text_content, 'plain'))
        msg.attach(MIMEText(html_content, 'html'))

        # Send
        with smtplib.SMTP(smtp_server, smtp_port) as server:
            if use_tls:
                server.starttls()
            server.login(username, password)
            server.sendmail(from_addr, to_addrs, msg.as_string())

        print(f"[NOTIFY] Email sent for {alert['severity']} alert")

    def _send_webhook(self, alert: Dict):
        """Send webhook notification"""
        webhook_config = config.get_section('notifications').get('webhook', {})

        url = webhook_config.get('url')
        webhook_type = webhook_config.get('type', 'generic')

        if not url:
            print("[NOTIFY] Webhook URL not configured")
            return

        # Format payload based on type
        if webhook_type == 'slack':
            payload = self._format_slack_payload(alert)
        elif webhook_type == 'discord':
            payload = self._format_discord_payload(alert)
        elif webhook_type == 'teams':
            payload = self._format_teams_payload(alert)
        else:
            payload = self._format_generic_payload(alert)

        # Send request
        data = json.dumps(payload).encode('utf-8')
        req = urllib.request.Request(
            url,
            data=data,
            headers={'Content-Type': 'application/json'}
        )

        with urllib.request.urlopen(req, timeout=10) as response:
            if response.status == 200:
                print(f"[NOTIFY] Webhook sent for {alert['severity']} alert")
            else:
                print(f"[NOTIFY] Webhook returned status {response.status}")

    def _format_alert_text(self, alert: Dict) -> str:
        """Format alert as plain text"""
        return f"""
N45 IDS SECURITY ALERT
======================

Severity: {alert.get('severity', 'Unknown').upper()}
Title: {alert.get('title', 'Security Alert')}
Time: {alert.get('timestamp', datetime.now().isoformat())}

Details:
- Source IP: {alert.get('src_ip', 'N/A')}
- Destination IP: {alert.get('dst_ip', 'N/A')}
- Confidence: {alert.get('confidence', 'N/A')}%

Description:
{alert.get('description', 'No description available')}

--
This is an automated alert from N45 IDS
"""

    def _format_alert_html(self, alert: Dict) -> str:
        """Format alert as HTML"""
        severity = alert.get('severity', 'unknown')
        color = {
            'critical': '#dc3545',
            'high': '#fd7e14',
            'medium': '#ffc107',
            'low': '#17a2b8'
        }.get(severity, '#6c757d')

        return f"""
<html>
<body style="font-family: Arial, sans-serif; padding: 20px;">
    <div style="border-left: 4px solid {color}; padding-left: 15px;">
        <h2 style="color: {color}; margin: 0;">N45 IDS Security Alert</h2>
        <p style="color: #666; margin: 5px 0;">{alert.get('timestamp', '')}</p>
    </div>

    <div style="background: #f8f9fa; padding: 15px; margin: 15px 0; border-radius: 5px;">
        <p><strong>Severity:</strong> <span style="color: {color}; font-weight: bold;">{severity.upper()}</span></p>
        <p><strong>Title:</strong> {alert.get('title', 'Security Alert')}</p>
        <p><strong>Source IP:</strong> {alert.get('src_ip', 'N/A')}</p>
        <p><strong>Destination IP:</strong> {alert.get('dst_ip', 'N/A')}</p>
        <p><strong>Confidence:</strong> {alert.get('confidence', 'N/A')}%</p>
    </div>

    <p><strong>Description:</strong></p>
    <p style="color: #333;">{alert.get('description', 'No description available')}</p>

    <hr style="border: none; border-top: 1px solid #ddd; margin: 20px 0;">
    <p style="color: #999; font-size: 12px;">This is an automated alert from N45 IDS</p>
</body>
</html>
"""

    def _format_slack_payload(self, alert: Dict) -> Dict:
        """Format for Slack webhook"""
        severity = alert.get('severity', 'unknown')
        color = {
            'critical': '#dc3545',
            'high': '#fd7e14',
            'medium': '#ffc107',
            'low': '#17a2b8'
        }.get(severity, '#6c757d')

        return {
            "attachments": [{
                "color": color,
                "title": f"{severity.upper()}: {alert.get('title', 'Security Alert')}",
                "text": alert.get('description', ''),
                "fields": [
                    {"title": "Source IP", "value": alert.get('src_ip', 'N/A'), "short": True},
                    {"title": "Destination IP", "value": alert.get('dst_ip', 'N/A'), "short": True},
                    {"title": "Confidence", "value": f"{alert.get('confidence', 'N/A')}%", "short": True},
                    {"title": "Time", "value": alert.get('timestamp', ''), "short": True}
                ],
                "footer": "N45 IDS"
            }]
        }

    def _format_discord_payload(self, alert: Dict) -> Dict:
        """Format for Discord webhook"""
        severity = alert.get('severity', 'unknown')
        color = {
            'critical': 0xdc3545,
            'high': 0xfd7e14,
            'medium': 0xffc107,
            'low': 0x17a2b8
        }.get(severity, 0x6c757d)

        return {
            "embeds": [{
                "title": f"{severity.upper()}: {alert.get('title', 'Security Alert')}",
                "description": alert.get('description', ''),
                "color": color,
                "fields": [
                    {"name": "Source IP", "value": alert.get('src_ip', 'N/A'), "inline": True},
                    {"name": "Destination IP", "value": alert.get('dst_ip', 'N/A'), "inline": True},
                    {"name": "Confidence", "value": f"{alert.get('confidence', 'N/A')}%", "inline": True}
                ],
                "footer": {"text": "N45 IDS"},
                "timestamp": alert.get('timestamp', datetime.now().isoformat())
            }]
        }

    def _format_teams_payload(self, alert: Dict) -> Dict:
        """Format for Microsoft Teams webhook"""
        severity = alert.get('severity', 'unknown')
        color = {
            'critical': 'dc3545',
            'high': 'fd7e14',
            'medium': 'ffc107',
            'low': '17a2b8'
        }.get(severity, '6c757d')

        return {
            "@type": "MessageCard",
            "@context": "http://schema.org/extensions",
            "themeColor": color,
            "summary": f"N45 IDS Alert: {alert.get('title', 'Security Alert')}",
            "sections": [{
                "activityTitle": f"{severity.upper()}: {alert.get('title', 'Security Alert')}",
                "facts": [
                    {"name": "Source IP", "value": alert.get('src_ip', 'N/A')},
                    {"name": "Destination IP", "value": alert.get('dst_ip', 'N/A')},
                    {"name": "Confidence", "value": f"{alert.get('confidence', 'N/A')}%"},
                    {"name": "Time", "value": alert.get('timestamp', '')}
                ],
                "text": alert.get('description', '')
            }]
        }

    def _format_generic_payload(self, alert: Dict) -> Dict:
        """Format for generic webhook"""
        return {
            "event": "ids_alert",
            "severity": alert.get('severity', 'unknown'),
            "title": alert.get('title', 'Security Alert'),
            "description": alert.get('description', ''),
            "src_ip": alert.get('src_ip'),
            "dst_ip": alert.get('dst_ip'),
            "confidence": alert.get('confidence'),
            "timestamp": alert.get('timestamp', datetime.now().isoformat()),
            "flow_id": alert.get('flow_id')
        }


# Singleton instance
notification_manager = NotificationManager()
