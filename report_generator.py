"""
PDF Report Generator for N45 IDS
Generates professional security reports in PDF format
"""

import io
from datetime import datetime

# Try to import fpdf, provide fallback if not available
try:
    from fpdf import FPDF
    FPDF_AVAILABLE = True
except ImportError:
    try:
        # Try alternative import path
        from fpdf2 import FPDF
        FPDF_AVAILABLE = True
    except ImportError:
        FPDF_AVAILABLE = False
        # Create a dummy FPDF class for fallback
        class FPDF:
            def __init__(self):
                pass
        print("Warning: fpdf2 not installed. Install with: pip install fpdf2")

# Protocol name mapping (handles both numbers and existing names)
PROTOCOL_NAMES = {
    '1': 'ICMP',
    '2': 'IGMP', 
    '6': 'TCP',
    '17': 'UDP',
    '41': 'IPv6',
    '47': 'GRE',
    '50': 'ESP',
    '51': 'AH',
    '58': 'ICMPv6',
    '89': 'OSPF',
    '132': 'SCTP',
    'TCP': 'TCP',
    'UDP': 'UDP',
    'ICMP': 'ICMP',
    'IGMP': 'IGMP',
    'Other': 'Other',
}


def get_protocol_name(protocol):
    """Convert protocol to readable name"""
    proto_str = str(protocol).strip()
    return PROTOCOL_NAMES.get(proto_str, 'Other')


class IDSReport(FPDF):
    """Custom PDF class for IDS reports"""

    def __init__(self):
        if not FPDF_AVAILABLE:
            raise ImportError("fpdf2 library not available. Install with: pip install fpdf2")
        super().__init__()
        self.set_auto_page_break(auto=True, margin=15)

    def header(self):
        """Page header"""
        self.set_font('Helvetica', 'B', 20)
        self.set_text_color(41, 128, 185)
        self.cell(0, 10, 'N45 IDS', border=0, align='L')
        self.set_font('Helvetica', '', 10)
        self.set_text_color(128, 128, 128)
        self.cell(0, 10, 'Network Intrusion Detection System', border=0, align='R')
        self.ln()
        self.set_draw_color(41, 128, 185)
        self.set_line_width(0.5)
        self.line(10, 22, 200, 22)
        self.ln(10)

    def footer(self):
        """Page footer"""
        self.set_y(-15)
        self.set_font('Helvetica', 'I', 8)
        self.set_text_color(128, 128, 128)
        self.cell(0, 10, f'Page {self.page_no()}/{{nb}}', align='C')

    def section_title(self, title):
        """Add a section title"""
        self.set_font('Helvetica', 'B', 14)
        self.set_text_color(52, 73, 94)
        self.set_fill_color(236, 240, 241)
        self.cell(0, 10, title, border=0, fill=True)
        self.ln()
        self.ln(2)

    def add_stat_row(self, stats_list):
        """Add a row of statistic boxes - fixed layout"""
        box_width = 45
        box_height = 22
        spacing = 3
        total_width = len(stats_list) * (box_width + spacing) - spacing
        start_x = (210 - total_width) / 2  # Center the boxes

        self.set_x(start_x)
        y_start = self.get_y()

        # Draw all boxes
        for i, (label, value, color) in enumerate(stats_list):
            x_pos = start_x + i * (box_width + spacing)

            # Draw colored box
            self.set_fill_color(*color)
            self.rect(x_pos, y_start, box_width, box_height, 'F')

            # Draw value (large, centered in upper part)
            self.set_xy(x_pos, y_start + 2)
            self.set_font('Helvetica', 'B', 14)
            self.set_text_color(255, 255, 255)
            self.cell(box_width, 10, str(value), align='C')

            # Draw label (small, centered in lower part)
            self.set_xy(x_pos, y_start + 12)
            self.set_font('Helvetica', '', 8)
            self.set_text_color(255, 255, 255)
            self.cell(box_width, 8, label, align='C')

        # Move cursor below all boxes
        self.set_xy(10, y_start + box_height + 5)

    def add_table(self, headers, data, col_widths=None):
        """Add a table"""
        if not col_widths:
            col_widths = [190 // len(headers)] * len(headers)

        # Header
        self.set_font('Helvetica', 'B', 9)
        self.set_fill_color(52, 73, 94)
        self.set_text_color(255, 255, 255)
        for i, header in enumerate(headers):
            self.cell(col_widths[i], 8, header, border=1, align='C', fill=True)
        self.ln()

        # Data rows
        self.set_font('Helvetica', '', 9)
        self.set_text_color(0, 0, 0)
        fill = False
        for row in data:
            if fill:
                self.set_fill_color(245, 245, 245)
            else:
                self.set_fill_color(255, 255, 255)
            for i, cell in enumerate(row):
                self.cell(col_widths[i], 7, str(cell)[:30], border=1, align='C', fill=True)
            self.ln()
            fill = not fill

    def add_summary_box(self, text, level='info'):
        """Add a colored summary box"""
        colors = {
            'success': (39, 174, 96),    # Green
            'info': (41, 128, 185),       # Blue
            'warning': (230, 126, 34),    # Orange
            'danger': (231, 76, 60)       # Red
        }
        color = colors.get(level, colors['info'])

        # Draw border
        self.set_draw_color(*color)
        self.set_line_width(0.5)

        # Light background
        self.set_fill_color(color[0] + 40 if color[0] < 215 else 255,
                           color[1] + 40 if color[1] < 215 else 255,
                           color[2] + 40 if color[2] < 215 else 255)

        x = self.get_x()
        y = self.get_y()

        # Calculate text height
        self.set_font('Helvetica', '', 10)
        # Estimate lines needed
        lines = len(text) // 85 + 1
        box_height = max(12, lines * 6 + 6)

        self.rect(x, y, 190, box_height, 'FD')

        self.set_xy(x + 3, y + 3)
        self.set_text_color(*color)
        self.multi_cell(184, 5, text)

        self.set_xy(10, y + box_height + 3)
        self.set_text_color(0, 0, 0)


def generate_pdf_report(data):
    """Generate a PDF report from the provided data"""
    if not FPDF_AVAILABLE:
        buffer = io.BytesIO()
        buffer.write(b"Error: fpdf2 library not installed. Run: pip install fpdf2")
        buffer.seek(0)
        return buffer

    pdf = IDSReport()
    pdf.alias_nb_pages()
    pdf.add_page()

    # Report Title
    pdf.set_font('Helvetica', 'B', 24)
    pdf.set_text_color(52, 73, 94)
    pdf.cell(0, 15, 'Security Analysis Report', align='C')
    pdf.ln()

    # Report metadata
    pdf.set_font('Helvetica', '', 10)
    pdf.set_text_color(128, 128, 128)
    generated_at = data['generated_at'].strftime('%Y-%m-%d %H:%M:%S')
    pdf.cell(0, 6, f"Generated: {generated_at}", align='C')
    pdf.ln()
    pdf.cell(0, 6, f"Time Range: Last {data['time_range_hours']} hours", align='C')
    pdf.ln()
    pdf.ln(10)

    # Executive Summary
    pdf.section_title('Executive Summary')
    pdf.ln(5)

    # Calculate metrics
    total_flows = data['total_flows']
    safe_count = data['severity_counts'].get('safe', 0)
    threat_count = total_flows - safe_count
    threat_pct = round((threat_count / total_flows * 100) if total_flows > 0 else 0, 1)

    # Stats boxes - using fixed layout
    pdf.add_stat_row([
        ('Total Flows', total_flows, (41, 128, 185)),      # Blue
        ('Alerts', data['total_alerts'], (230, 126, 34)),  # Orange
        ('Threats', threat_count, (231, 76, 60)),          # Red
        ('Threat Rate', f"{threat_pct}%", (155, 89, 182))  # Purple
    ])

    pdf.ln(5)

    # Summary text with colored box
    if threat_count == 0:
        summary = f"Analysis complete: {total_flows} network flows processed. No security threats detected. All traffic appears normal."
        level = 'success'
    elif threat_pct < 5:
        summary = f"Analysis complete: {total_flows} flows processed, {threat_count} potential threats ({threat_pct}%). Network security posture: GOOD."
        level = 'info'
    elif threat_pct < 20:
        summary = f"Analysis complete: {total_flows} flows processed, {threat_count} threats ({threat_pct}%). ATTENTION REQUIRED - elevated threat activity."
        level = 'warning'
    else:
        summary = f"Analysis complete: {total_flows} flows processed, {threat_count} threats ({threat_pct}%). CRITICAL - significant malicious activity detected!"
        level = 'danger'

    pdf.add_summary_box(summary, level)
    pdf.ln(5)

    # Threat Level Breakdown
    pdf.section_title('Threat Level Distribution')
    severity_data = []
    severity_labels = {
        'safe': 'Normal Traffic',
        'low': 'Low Risk',
        'medium': 'Medium Risk',
        'high': 'High Risk',
        'critical': 'Critical'
    }
    for level_key in ['safe', 'low', 'medium', 'high', 'critical']:
        count = data['severity_counts'].get(level_key, 0)
        pct = round((count / total_flows * 100) if total_flows > 0 else 0, 1)
        severity_data.append([severity_labels.get(level_key, level_key), count, f"{pct}%"])

    pdf.add_table(['Severity Level', 'Count', 'Percentage'], severity_data, [80, 55, 55])
    pdf.ln(5)

    # Classification Breakdown
    if data['threat_counts']:
        pdf.section_title('Traffic Classification')
        class_data = []
        for classification, count in sorted(data['threat_counts'].items(), key=lambda x: x[1], reverse=True):
            pct = round((count / total_flows * 100) if total_flows > 0 else 0, 1)
            class_data.append([classification, count, f"{pct}%"])

        pdf.add_table(['Classification', 'Count', 'Percentage'], class_data[:10], [100, 45, 45])
        pdf.ln(5)

    # Protocol Distribution - with proper names
    if data['protocol_counts']:
        pdf.section_title('Protocol Distribution')
        proto_data = []
        for protocol, count in sorted(data['protocol_counts'].items(), key=lambda x: x[1], reverse=True):
            proto_name = get_protocol_name(protocol)
            pct = round((count / total_flows * 100) if total_flows > 0 else 0, 1)
            proto_data.append([proto_name, count, f"{pct}%"])

        pdf.add_table(['Protocol', 'Count', 'Percentage'], proto_data, [80, 55, 55])
        pdf.ln(5)

    # Top Source IPs
    if data['top_sources']:
        pdf.section_title('Top Source IP Addresses')
        source_data = [[ip, count] for ip, count in data['top_sources'][:10]]
        pdf.add_table(['Source IP', 'Flow Count'], source_data, [120, 70])
        pdf.ln(5)

    # Top Destination IPs
    if data['top_destinations']:
        pdf.section_title('Top Destination IP Addresses')
        dest_data = [[ip, count] for ip, count in data['top_destinations'][:10]]
        pdf.add_table(['Destination IP', 'Flow Count'], dest_data, [120, 70])
        pdf.ln(5)

    # Critical Alerts
    if data['critical_alerts']:
        pdf.add_page()
        pdf.section_title('Critical Alerts')
        pdf.set_font('Helvetica', '', 9)
        pdf.set_text_color(231, 76, 60)
        pdf.multi_cell(0, 5, "The following critical security alerts require immediate attention:")
        pdf.set_text_color(0, 0, 0)
        pdf.ln(3)

        alert_data = []
        for alert in data['critical_alerts']:
            ts = alert.get('timestamp', '')[:19]
            title = alert.get('title', 'Unknown')[:25]
            src = alert.get('src_ip', 'N/A')
            dst = alert.get('dst_ip', 'N/A')
            alert_data.append([ts, title, src, dst])

        pdf.add_table(['Timestamp', 'Alert', 'Source IP', 'Dest IP'], alert_data, [45, 55, 45, 45])
        pdf.ln(5)

    # High Alerts
    if data['high_alerts']:
        pdf.section_title('High Severity Alerts')
        alert_data = []
        for alert in data['high_alerts']:
            ts = alert.get('timestamp', '')[:19]
            title = alert.get('title', 'Unknown')[:25]
            src = alert.get('src_ip', 'N/A')
            dst = alert.get('dst_ip', 'N/A')
            alert_data.append([ts, title, src, dst])

        pdf.add_table(['Timestamp', 'Alert', 'Source IP', 'Dest IP'], alert_data, [45, 55, 45, 45])
        pdf.ln(5)

    # Recommendations
    pdf.add_page()
    pdf.section_title('Recommendations')
    pdf.ln(3)

    recommendations = []
    critical_count = len(data['critical_alerts'])
    high_count = len(data['high_alerts'])
    rec_num = 1

    if critical_count > 0:
        recommendations.append(f"{rec_num}. URGENT: {critical_count} critical alert(s) detected. Investigate immediately and isolate affected systems if necessary.")
        rec_num += 1

    if high_count > 0:
        recommendations.append(f"{rec_num}. HIGH PRIORITY: {high_count} high severity alert(s) require prompt investigation within 24 hours.")
        rec_num += 1

    if data['severity_counts'].get('medium', 0) > 10:
        recommendations.append(f"{rec_num}. Review medium-severity alerts for potential patterns or coordinated attack attempts.")
        rec_num += 1

    if len(data['top_sources']) > 0 and total_flows > 0:
        top_src = data['top_sources'][0][0]
        top_count = data['top_sources'][0][1]
        if top_count > total_flows * 0.3:
            recommendations.append(f"{rec_num}. Monitor IP {top_src} - responsible for {round(top_count/total_flows*100, 1)}% of traffic.")
            rec_num += 1

    if threat_pct > 20:
        recommendations.append(f"{rec_num}. Consider implementing additional firewall rules to block identified threat sources.")
        rec_num += 1
        recommendations.append(f"{rec_num}. Review and update intrusion prevention system (IPS) signatures.")
        rec_num += 1

    if not recommendations:
        recommendations = [
            "1. Continue monitoring network traffic for anomalies.",
            "2. Ensure all security patches are up to date.",
            "3. Perform regular security audits and penetration testing.",
            "4. Review firewall rules and access control policies periodically."
        ]

    pdf.set_font('Helvetica', '', 10)
    for rec in recommendations:
        pdf.multi_cell(0, 6, rec)
        pdf.ln(2)

    # Footer notes
    pdf.ln(10)
    pdf.set_font('Helvetica', 'I', 8)
    pdf.set_text_color(128, 128, 128)
    pdf.multi_cell(0, 4, "This report was automatically generated by N45 IDS. Classifications are based on machine learning models trained on the CICIDS2017 dataset. Results should be reviewed by security personnel. False positives may occur.")

    # Output to buffer - Use most compatible method
    try:
        # Method 1: Try the newer dest='S' approach
        try:
            output = pdf.output(dest='S')
            
            # Convert to bytes if it's a string
            if isinstance(output, str):
                output = output.encode('latin1')
                
            buffer = io.BytesIO()
            buffer.write(output)
            buffer.seek(0)
            return buffer
            
        except (TypeError, AttributeError):
            # Method 2: Try direct bytes output
            output = pdf.output()
            
            if isinstance(output, bytes):
                buffer = io.BytesIO()
                buffer.write(output)
                buffer.seek(0)
                return buffer
            else:
                # Method 3: Fallback to buffer method
                buffer = io.BytesIO()
                pdf.output(buffer)
                buffer.seek(0)
                return buffer
                
    except Exception as e:
        print(f"Error generating PDF: {e}")
        # Return error message as plain text
        error_buffer = io.BytesIO()
        error_msg = f"PDF Generation Error: {str(e)}\n\nThis appears to be an FPDF compatibility issue.\nTry running: pip uninstall fpdf2 && pip install fpdf2==2.7.4"
        error_buffer.write(error_msg.encode())
        error_buffer.seek(0)
        return error_buffer
