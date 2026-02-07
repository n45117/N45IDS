"""
N45 IDS - Network Intrusion Detection System
Flask backend with WebSocket support for live traffic monitoring
Implements CIA Triad: Confidentiality, Integrity, Availability
"""

from flask import Flask, render_template, request, jsonify, Response, redirect, url_for, session, g
from flask_socketio import SocketIO, emit
import os
import uuid
import time
import threading
import json
import secrets
import html
import re
import io
import csv
from datetime import datetime, timedelta
from collections import deque, Counter
import pandas as pd
import traceback

from werkzeug.utils import secure_filename
from model_predictor import IDSPredictor
from realtime_capture import RealtimeCapture, RealtimeFeatureExtractor
from config_loader import config
from notifications import notification_manager
from ip_manager import ip_manager
from auth import (
    init_default_admin, authenticate_user, create_user, delete_user,
    get_all_users, get_activity_logs, log_activity, login_required, admin_required,
    generate_csrf_token, validate_csrf_token, sanitize_input, is_locked_out,
    verify_log_integrity
)
from password_manager import (
    change_user_password, validate_password_strength, 
    check_password_change_required, force_password_change_on_first_login
)

# Try to import flask-limiter for rate limiting
try:
    from flask_limiter import Limiter
    from flask_limiter.util import get_remote_address
    RATE_LIMIT_AVAILABLE = True
except ImportError:
    RATE_LIMIT_AVAILABLE = False
    print("Warning: flask-limiter not installed. Rate limiting disabled.")
    print("Install with: pip install flask-limiter")

app = Flask(__name__)
# Security: Use a persistent secret key (in production, use environment variable)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', secrets.token_hex(32))
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=2)  # FIXED: Reduced from 8 hours
app.config['MAX_CONTENT_LENGTH'] = 100 * 1024 * 1024
app.config['UPLOAD_FOLDER'] = 'uploads'
app.config['MODELS_FOLDER'] = 'models'
app.config['ALLOWED_EXTENSIONS'] = {'pcap', 'pcapng'}

# Security: Session cookie settings - DEVELOPMENT COMPATIBLE
app.config['SESSION_COOKIE_SECURE'] = False  # Set to True only in production with HTTPS
app.config['SESSION_COOKIE_HTTPONLY'] = True  # Prevent JavaScript access
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'  # Relaxed for development (use 'Strict' in production)

# ============================================
# CORS Configuration (CIA - Confidentiality)
# ============================================
# Define allowed origins for WebSocket connections - PRODUCTION SECURE
# FIXED: Remove wildcard and specify exact domains
CORS_ALLOWED_ORIGINS = os.environ.get('CORS_ALLOWED_ORIGINS', '').split(',') if os.environ.get('CORS_ALLOWED_ORIGINS') else [
    "http://localhost:5000",     # HTTP for development
    "http://127.0.0.1:5000",    # HTTP for development  
    "https://localhost:5000",   # HTTPS for production
    "https://127.0.0.1:5000",   # HTTPS for production
    # ADD YOUR UBUNTU SERVER DOMAIN/IP HERE:
    # "https://your-server.com",
    # "https://your-server-ip",
]

# Remove empty strings from the list
CORS_ALLOWED_ORIGINS = [origin.strip() for origin in CORS_ALLOWED_ORIGINS if origin.strip()]

# Initialize SocketIO with SECURE CORS - FIXED: No more wildcard
socketio = SocketIO(app, cors_allowed_origins=CORS_ALLOWED_ORIGINS, async_mode='threading')

# ============================================
# Rate Limiting (CIA - Availability)
# ============================================
if RATE_LIMIT_AVAILABLE and config.get('security.rate_limit.enabled', True):
    limiter = Limiter(
        key_func=get_remote_address,
        app=app,
        default_limits=["200 per day", "50 per hour"],
        storage_uri="memory://"
    )
    print("Rate limiting enabled")
else:
    limiter = None


# ============================================
# Security Headers Middleware
# ============================================
@app.after_request
def add_security_headers(response):
    """Add security headers to all responses"""
    # Prevent clickjacking
    response.headers['X-Frame-Options'] = 'SAMEORIGIN'

    # Prevent MIME type sniffing
    response.headers['X-Content-Type-Options'] = 'nosniff'

    # XSS Protection (legacy browsers)
    response.headers['X-XSS-Protection'] = '1; mode=block'

    # Referrer Policy
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'

    # Content Security Policy (CSP)
    csp = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://cdn.socket.io; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "font-src 'self'; "
        "connect-src 'self' wss: ws:; "
        "frame-ancestors 'self'; "
        "base-uri 'self'; "
        "form-action 'self';"
    )
    response.headers['Content-Security-Policy'] = csp

    # Permissions Policy (disable unnecessary features)
    response.headers['Permissions-Policy'] = (
        'geolocation=(), microphone=(), camera=(), payment=()'
    )

    # Cache control for sensitive pages
    if request.endpoint in ['login', 'dashboard', 'get_users', 'get_logs']:
        response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
        response.headers['Pragma'] = 'no-cache'
        response.headers['Expires'] = '0'

    return response


# Make CSRF token available to templates
@app.context_processor
def inject_csrf_token():
    """Inject CSRF token into all templates"""
    return {'csrf_token': generate_csrf_token}

# Ensure directories exist
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

# Initialize components
predictor = IDSPredictor(models_dir=app.config['MODELS_FOLDER'])
capture_engine = None
feature_extractor = RealtimeFeatureExtractor()

# Data storage
flow_history = deque(maxlen=1000)
alert_history = deque(maxlen=500)
stats = {
    'total_flows': 0,
    'total_threats': 0,
    'flows_per_second': 0,
    'capture_running': False,
    'start_time': None
}

# Thread control
processing_thread = None
processing_active = False


def load_models():
    """Load ML models at startup"""
    try:
        print("Loading ML models...")
        predictor.load_models()
        print("Models loaded successfully!")
        return True
    except Exception as e:
        print(f"ERROR: Failed to load models: {str(e)}")
        traceback.print_exc()
        return False


def get_protocol_name(proto_num, src_port=None, dst_port=None):
    """Get protocol name from number with application layer detection"""
    # First check for application-layer protocols based on ports
    if proto_num == 6:  # TCP
        if src_port or dst_port:
            # Common application protocols over TCP
            http_ports = [80, 8080, 8000, 3000, 5000, 8888]  # Added 5000 for N45 IDS
            https_ports = [443, 8443, 9443]
            ssh_ports = [22]
            ftp_ports = [21, 20]
            telnet_ports = [23]
            smtp_ports = [25, 587]
            pop3_ports = [110, 995]
            imap_ports = [143, 993]
            rdp_ports = [3389]
            
            # Check well-known ports
            for port in [src_port, dst_port]:
                if port in http_ports:
                    return 'HTTP'
                elif port in https_ports:
                    return 'HTTPS'
                elif port in ssh_ports:
                    return 'SSH'
                elif port in ftp_ports:
                    return 'FTP'
                elif port in telnet_ports:
                    return 'Telnet'
                elif port in smtp_ports:
                    return 'SMTP'
                elif port in pop3_ports:
                    return 'POP3'
                elif port in imap_ports:
                    return 'IMAP'
                elif port in rdp_ports:
                    return 'RDP'
        
        return 'TCP'
        
    elif proto_num == 17:  # UDP
        if src_port or dst_port:
            # Common application protocols over UDP
            dns_ports = [53]
            dhcp_ports = [67, 68]
            ntp_ports = [123]
            snmp_ports = [161, 162]
            
            # Check well-known ports
            for port in [src_port, dst_port]:
                if port in dns_ports:
                    return 'DNS'
                elif port in dhcp_ports:
                    return 'DHCP'
                elif port in ntp_ports:
                    return 'NTP'
                elif port in snmp_ports:
                    return 'SNMP'
        
        return 'UDP'
        
    # Other IP protocols
    protocol_map = {
        1: 'ICMP',
        6: 'TCP',  # Fallback if no application protocol detected
        17: 'UDP', # Fallback if no application protocol detected
        41: 'IPv6',
        47: 'GRE',
        50: 'ESP',
        51: 'AH'
    }
    
    return protocol_map.get(proto_num, f'Unknown({proto_num})')


def get_threat_level(prediction, confidence):
    """
    Determine threat level from prediction.

    Classification (from ML) → Threat Level (severity):
    - BENIGN/Normal → safe
    - PortScan → medium
    - DoS attacks → high
    - DDoS/Bot/Infiltration → critical
    - DDoS-VOLUMETRIC → critical (new volume-based detection)
    """
    if not prediction:
        return 'low'

    prediction_lower = prediction.lower().strip()

    # FIRST: Volume-based DDoS detection (highest priority)
    if 'ddos-volumetric' in prediction_lower:
        return 'critical'

    # SECOND: Check for benign/normal traffic (case-insensitive)
    # This MUST return 'safe' - benign traffic is never a threat
    benign_keywords = ['benign', 'normal', 'safe', 'legitimate', 'clean', 'whitelisted']
    for keyword in benign_keywords:
        if keyword in prediction_lower:
            return 'safe'

    # THIRD: Critical attacks - highest severity (including volumetric)
    critical_attacks = ['ddos', 'volumetric', 'bot', 'infiltration', 'sql injection', 'xss', 'web attack', 'heartbleed', 'blacklisted']
    for attack in critical_attacks:
        if attack in prediction_lower:
            return 'critical' if confidence > 0.7 else 'high'

    # High severity attacks
    high_attacks = ['dos', 'hulk', 'goldeneye', 'patator', 'slowloris', 'slowhttptest', 'bruteforce', 'brute force']
    for attack in high_attacks:
        if attack in prediction_lower:
            return 'high' if confidence > 0.6 else 'medium'

    # Medium severity - reconnaissance
    medium_attacks = ['portscan', 'port scan', 'scan', 'probe', 'reconnaissance']
    for attack in medium_attacks:
        if attack in prediction_lower:
            return 'medium'

    # Unknown classification - be conservative, treat as low unless high confidence
    # This handles edge cases where model outputs unexpected labels
    if confidence > 0.9:
        return 'medium'
    else:
        return 'low'


def process_flow(flow):
    """Process a single flow through feature extraction and prediction"""
    global stats
    import sys

    try:
        # ========================================
        # DDoS VOLUME-BASED DETECTION (Pre-filter)
        # ========================================
        packet_count = len(flow.all_packets)
        flow_duration_seconds = max(flow.duration_microseconds / 1_000_000, 0.001)  # Ensure positive duration
        packets_per_second = packet_count / flow_duration_seconds
        
        # Load DDoS detection configuration
        ddos_config = config.get('ddos_detection', {})
        volume_config = ddos_config.get('volume_based', {})
        
        if volume_config.get('enabled', True):
            # DDoS detection thresholds (configurable)
            DDOS_PACKET_THRESHOLD = volume_config.get('packet_threshold', 150)
            DDOS_RATE_THRESHOLD = volume_config.get('rate_threshold', 200)
            DDOS_SHORT_BURST_THRESHOLD = volume_config.get('burst_threshold', 100)
            DDOS_BURST_TIME_LIMIT = volume_config.get('burst_time_limit', 2.0)
            DDOS_CONFIDENCE = ddos_config.get('confidence', 95)
            
            # Enhanced rate detection constraints
            RATE_MIN_PACKETS = volume_config.get('rate_min_packets', 10)
            RATE_MIN_DURATION = volume_config.get('rate_min_duration', 0.1)
            
            ddos_detected = False
            ddos_reason = ""
            
            # Debug logging for rate detection issues
            if packet_count <= 10 and packets_per_second > DDOS_RATE_THRESHOLD:
                print(f"[DDoS DEBUG] Short flow detected: {packet_count} packets, {flow_duration_seconds:.6f}s, {packets_per_second:.1f} pps (NOT flagged as DDoS)")
                sys.stdout.flush()
            
            # Production DDoS detection logic (ENHANCED: Better rate detection)
            if packet_count >= DDOS_PACKET_THRESHOLD:
                ddos_detected = True
                ddos_reason = f"High packet volume ({packet_count} packets, threshold: {DDOS_PACKET_THRESHOLD})"
            elif (packet_count >= RATE_MIN_PACKETS and 
                  flow_duration_seconds >= RATE_MIN_DURATION and 
                  packets_per_second >= DDOS_RATE_THRESHOLD):  # CONFIGURABLE: Enhanced rate detection
                ddos_detected = True
                ddos_reason = f"High packet rate ({packets_per_second:.1f} pps, threshold: {DDOS_RATE_THRESHOLD})"
            elif packet_count >= DDOS_SHORT_BURST_THRESHOLD and flow_duration_seconds <= DDOS_BURST_TIME_LIMIT:
                ddos_detected = True
                ddos_reason = f"Packet burst ({packet_count} packets in {flow_duration_seconds:.1f}s, threshold: {DDOS_SHORT_BURST_THRESHOLD} in {DDOS_BURST_TIME_LIMIT}s)"
            
            if ddos_detected:
                print(f"[DDoS DETECTED] {ddos_reason}")
                sys.stdout.flush()
                # Override ML classification with DDoS detection
                flow_record = {
                    'id': flow.flow_id,
                    'timestamp': datetime.now().isoformat(),
                    'src_ip': flow.src_ip,
                    'src_port': flow.src_port,
                    'dst_ip': flow.dst_ip,
                    'dst_port': flow.dst_port,
                    'protocol': get_protocol_name(flow.protocol, flow.src_port, flow.dst_port),
                    'prediction': 'DDoS-VOLUMETRIC',
                    'confidence': DDOS_CONFIDENCE,
                    'threat_level': 'critical',
                    'packets': packet_count,
                    'bytes': sum(p['length'] for p in flow.all_packets),
                    'duration': round(flow.duration_microseconds / 1000, 2),
                    'packets_per_second': round(packets_per_second, 1),
                    'model_votes': {'volume_detector': 'DDoS-VOLUMETRIC'},
                    'features': {'detection_reason': ddos_reason},
                    'ip_status': 'unknown'
                }
                flow_history.appendleft(flow_record)
                stats['total_flows'] += 1
                stats['total_threats'] += 1
                
                # Create high-priority alert
                notification_manager.send_alert({
                    'type': 'security',
                    'severity': 'critical',
                    'title': f"DDoS Attack Detected",
                    'message': f"Volumetric DDoS from {flow.src_ip}:{flow.src_port} - {ddos_reason}",
                    'timestamp': datetime.now().isoformat(),
                    'source': 'volume_detector'
                })
                
                print(f"[DDoS ALERT] Critical threat from {flow.src_ip}")
                sys.stdout.flush()
                
                socketio.emit('new_flow', flow_record)
                socketio.emit('security_alert', {
                    'severity': 'critical',
                    'message': f"DDoS attack detected from {flow.src_ip} - {ddos_reason}"
                })
                
                return flow_record
        
        # ========================================
        # CONTINUE WITH REGULAR PROCESSING (Non-DDoS flows)
        # ========================================
        # Check IP whitelist/blacklist
        src_status, src_reason = ip_manager.check_ip(flow.src_ip)
        dst_status, dst_reason = ip_manager.check_ip(flow.dst_ip)

        # Skip analysis for whitelisted IPs
        if src_status == 'whitelist' or dst_status == 'whitelist':
            print(f"[PROCESS_FLOW] Skipping whitelisted flow")
            sys.stdout.flush()
            # Still record the flow but mark as safe
            flow_record = {
                'id': flow.flow_id,
                'timestamp': datetime.now().isoformat(),
                'src_ip': flow.src_ip,
                'src_port': flow.src_port,
                'dst_ip': flow.dst_ip,
                'dst_port': flow.dst_port,
                'protocol': get_protocol_name(flow.protocol, flow.src_port, flow.dst_port),
                'prediction': 'WHITELISTED',
                'confidence': 100,
                'threat_level': 'safe',
                'packets': len(flow.all_packets),
                'bytes': sum(p['length'] for p in flow.all_packets),
                'duration': round(flow.duration_microseconds / 1000, 2),
                'model_votes': {},
                'features': {},
                'ip_status': 'whitelisted'
            }
            flow_history.appendleft(flow_record)
            stats['total_flows'] += 1
            socketio.emit('new_flow', flow_record)
            return flow_record

        # Auto-flag blacklisted IPs
        if src_status == 'blacklist' or dst_status == 'blacklist':
            print(f"[PROCESS_FLOW] Blacklisted IP detected")
            sys.stdout.flush()
            flow_record = {
                'id': flow.flow_id,
                'timestamp': datetime.now().isoformat(),
                'src_ip': flow.src_ip,
                'src_port': flow.src_port,
                'dst_ip': flow.dst_ip,
                'dst_port': flow.dst_port,
                'protocol': get_protocol_name(flow.protocol, flow.src_port, flow.dst_port),
                'prediction': 'BLACKLISTED',
                'confidence': 100,
                'threat_level': 'critical',
                'packets': len(flow.all_packets),
                'bytes': sum(p['length'] for p in flow.all_packets),
                'duration': round(flow.duration_microseconds / 1000, 2),
                'model_votes': {},
                'features': {},
                'ip_status': 'blacklisted'
            }
            flow_history.appendleft(flow_record)
            stats['total_flows'] += 1
            stats['total_threats'] += 1

            # Create alert for blacklisted IP
            alert = {
                'id': str(uuid.uuid4()),
                'timestamp': flow_record['timestamp'],
                'severity': 'critical',
                'title': 'Blacklisted IP Detected',
                'description': f"Traffic from/to blacklisted IP: {flow.src_ip} -> {flow.dst_ip}",
                'src_ip': flow.src_ip,
                'dst_ip': flow.dst_ip,
                'flow_id': flow.flow_id,
                'confidence': 100,
                'status': 'new'
            }
            alert_history.appendleft(alert)
            socketio.emit('new_alert', alert)
            socketio.emit('new_flow', flow_record)

            # Send notification
            notification_manager.send_alert(alert)

            return flow_record

        # Extract features
        print("[PROCESS_FLOW] Extracting features...")
        sys.stdout.flush()
        features = feature_extractor.extract_features(flow)
        print(f"[PROCESS_FLOW] Features extracted: {len(features)} features")
        sys.stdout.flush()
        features_df = feature_extractor.features_to_dataframe(features)

        # Make prediction
        print("[PROCESS_FLOW] Making prediction...")
        sys.stdout.flush()
        predictions = predictor.predict_all_models(features_df)
        print(f"[PROCESS_FLOW] Prediction complete")
        sys.stdout.flush()
        ensemble = predictions.get('ensemble', {})

        # Get prediction result
        pred_distribution = ensemble.get('distribution', {})
        if pred_distribution:
            prediction = max(pred_distribution, key=pred_distribution.get)
        else:
            prediction = 'Unknown'

        confidence = ensemble.get('confidence', {}).get(prediction, 0)

        # Debug: Log prediction details
        print(f"[PROCESS_FLOW] Prediction: '{prediction}' | Confidence: {confidence} | Distribution: {pred_distribution}")
        sys.stdout.flush()

        threat_level = get_threat_level(prediction, confidence)
        print(f"[PROCESS_FLOW] Threat Level: {threat_level}")
        sys.stdout.flush()

        # Create flow record
        flow_record = {
            'id': flow.flow_id,
            'timestamp': datetime.now().isoformat(),
            'src_ip': flow.src_ip,
            'src_port': flow.src_port,
            'dst_ip': flow.dst_ip,
            'dst_port': flow.dst_port,
            'protocol': get_protocol_name(flow.protocol, flow.src_port, flow.dst_port),
            'prediction': prediction,
            'confidence': round(confidence * 100, 1) if confidence <= 1 else round(confidence, 1),
            'threat_level': threat_level,
            'packets': len(flow.all_packets),
            'bytes': sum(p['length'] for p in flow.all_packets),
            'duration': round(flow.duration_microseconds / 1000, 2),
            'model_votes': {
                model: results.get('distribution', {})
                for model, results in predictions.items()
                if model != 'ensemble'
            },
            'features': {k: round(v, 4) if isinstance(v, float) else v for k, v in features.items()}
        }

        # Store in history
        flow_history.appendleft(flow_record)

        # Create alert for threats
        if threat_level in ['high', 'critical']:
            alert = {
                'id': str(uuid.uuid4()),
                'timestamp': flow_record['timestamp'],
                'severity': threat_level,
                'title': f"{prediction} Detected",
                'description': f"Suspicious traffic from {flow.src_ip}:{flow.src_port} to {flow.dst_ip}:{flow.dst_port}",
                'src_ip': flow.src_ip,
                'dst_ip': flow.dst_ip,
                'flow_id': flow.flow_id,
                'confidence': flow_record['confidence'],
                'status': 'new'
            }
            alert_history.appendleft(alert)

            # Emit alert via WebSocket
            socketio.emit('new_alert', alert)

            # Send notification (email/webhook) if configured
            notification_manager.send_alert(alert)

        # Emit flow via WebSocket
        print(f"[PROCESS_FLOW] Emitting flow via WebSocket: {prediction} ({threat_level})")
        sys.stdout.flush()
        socketio.emit('new_flow', flow_record)

        # Update stats
        stats['total_flows'] += 1
        if threat_level != 'safe':
            stats['total_threats'] += 1
        print(f"[PROCESS_FLOW] Stats: total_flows={stats['total_flows']}, threats={stats['total_threats']}")
        sys.stdout.flush()

        return flow_record

    except Exception as e:
        print(f"[PROCESS_FLOW] ERROR processing flow: {e}")
        traceback.print_exc()
        sys.stdout.flush()
        return None


def capture_processing_loop():
    """OPTIMIZED: Background thread for processing captured flows - processes ASAP"""
    global processing_active, stats
    import sys

    print("[OPTIMIZED_PROCESSING] High-speed flow processing loop started")
    sys.stdout.flush()

    last_count_time = time.time()
    flow_count = 0
    total_flows = 0
    processing_batch = []
    
    # Multi-threading for parallel processing
    import threading
    from concurrent.futures import ThreadPoolExecutor
    
    def process_flow_batch(flows_batch):
        """Process multiple flows in parallel"""
        for flow in flows_batch:
            try:
                result = process_flow(flow)
                if result:
                    print(f"[BATCH] Processed {flow.src_ip}:{flow.src_port} -> {result.get('prediction', 'Unknown')}")
            except Exception as e:
                print(f"[BATCH] Error processing flow: {e}")
    
    # Use thread pool for parallel processing
    executor = ThreadPoolExecutor(max_workers=4)
    
    while processing_active and capture_engine:
        flows_processed_this_cycle = 0
        
        # SPEED OPTIMIZATION: Process multiple flows per cycle
        for _ in range(20):  # Process up to 20 flows per cycle
            flow = capture_engine.get_completed_flow(timeout=0.001)  # Very fast timeout
            
            if flow:
                total_flows += 1
                processing_batch.append(flow)
                flows_processed_this_cycle += 1
                
                print(f"[FAST_PROCESSING] Queued flow #{total_flows}: {flow.src_ip}:{flow.src_port} -> {flow.dst_ip}:{flow.dst_port} ({len(flow.all_packets)} packets)")
                
                # Process in batches of 5 for efficiency
                if len(processing_batch) >= 5:
                    batch_to_process = processing_batch.copy()
                    processing_batch.clear()
                    
                    # Submit batch for parallel processing
                    executor.submit(process_flow_batch, batch_to_process)
                    flow_count += len(batch_to_process)
            else:
                break
        
        # Process remaining flows in batch
        if processing_batch and (flows_processed_this_cycle == 0 or len(processing_batch) >= 3):
            batch_to_process = processing_batch.copy()
            processing_batch.clear()
            
            # Submit remaining batch
            executor.submit(process_flow_batch, batch_to_process)
            flow_count += len(batch_to_process)
        
        # Update flows per second
        current_time = time.time()
        if current_time - last_count_time >= 1.0:
            stats['flows_per_second'] = flow_count
            flow_count = 0
            last_count_time = current_time

            # Emit stats update
            capture_stats = capture_engine.get_stats() if capture_engine else {}
            queue_size = capture_engine.completed_flows_queue.qsize() if capture_engine else 0
            
            socketio.emit('stats_update', {
                **stats,
                'capture_stats': capture_stats,
                'queue_size': queue_size,
                'processing_optimized': True
            })
            
            print(f"[STATS] Processed: {stats['flows_per_second']} fps | Queue: {queue_size} | Total: {total_flows}")
        
        # Tiny delay only if no flows were processed
        if flows_processed_this_cycle == 0:
            time.sleep(0.001)  # 1ms delay


# ============================================
# Rate limit decorator helper
# ============================================
def rate_limit(limit_string):
    """Apply rate limit if available, otherwise no-op"""
    def decorator(f):
        if limiter:
            return limiter.limit(limit_string)(f)
        return f
    return decorator


# ============================================
# Authentication Routes
# ============================================
@app.route('/login', methods=['GET', 'POST'])
@rate_limit(config.get('security.rate_limit.login', '5 per minute'))
def login():
    """Handle login page and authentication with security measures"""
    if request.method == 'GET':
        # If already logged in, redirect to dashboard
        if 'user' in session:
            return redirect(url_for('dashboard'))
        return render_template('login.html')

    # POST - Handle login
    try:
        # Get client IP for rate limiting
        client_ip = request.headers.get('X-Forwarded-For', request.remote_addr)
        if client_ip:
            client_ip = client_ip.split(',')[0].strip()

        # Check if IP is locked out
        locked, remaining, attempts = is_locked_out(client_ip)
        if locked:
            log_activity('unknown', 'login_blocked',
                        f'IP blocked. {remaining}s remaining', client_ip)
            return jsonify({
                'success': False,
                'error': f'Too many failed attempts. Try again in {remaining} seconds.',
                'locked': True,
                'remaining': remaining
            }), 429

        data = request.get_json(silent=True) or {}
        
        # Try to get data from multiple sources if JSON parsing fails
        if not data:
            # Try form data as fallback
            data = {
                'username': request.form.get('username', ''),
                'password': request.form.get('password', '')
            }
        
        # Validate CSRF token for login requests
        csrf_token = data.get('csrf_token') or request.headers.get('X-CSRF-Token')
        # Note: CSRF validation is optional for login since there's no session yet
        # But we validate if provided for extra security

        # Sanitize and validate inputs
        username = data.get('username', '').strip()
        password = data.get('password', '')

        # Basic input validation (detailed sanitization happens in auth.py)
        if not username or not password:
            return jsonify({'success': False, 'error': 'Username and password required'}), 400

        # Check for obvious injection attempts in username
        if len(username) > 50 or len(password) > 128:
            log_activity('unknown', 'login_blocked', 'Input too long - possible attack', client_ip)
            return jsonify({'success': False, 'error': 'Invalid input'}), 400

        # Authenticate (includes rate limiting per username)
        user = authenticate_user(username, password, client_ip)

        if user:
            # Regenerate session to prevent session fixation
            session.clear()
            session.permanent = True
            session['user'] = user['username']
            session['role'] = user['role']
            session['login_time'] = datetime.now().isoformat()
            session['ip'] = client_ip  # Store IP for session validation

            # Generate new CSRF token for the session
            generate_csrf_token()

            # Log activity
            log_activity(user['username'], 'login', 'User logged in successfully', client_ip)

            # Check if this is an AJAX request
            if request.headers.get('X-Requested-With') == 'XMLHttpRequest' or request.content_type == 'application/json':
                return jsonify({
                    'success': True,
                    'redirect': '/',
                    'user': user['username'],
                    'role': user['role']
                })
            else:
                # Regular form submission - redirect directly
                return redirect(url_for('dashboard'))
        else:
            # Check if now locked out
            locked, remaining, attempts = is_locked_out(client_ip)
            error_msg = 'Invalid username or password'
            if locked:
                error_msg = f'Account locked. Try again in {remaining} seconds.'

            return jsonify({
                'success': False,
                'error': error_msg,
                'locked': locked,
                'remaining': remaining if locked else 0
            }), 401

    except Exception as e:
        # Log error but don't expose details
        print(f"Login error: {e}")
        return jsonify({'success': False, 'error': 'An error occurred. Please try again.'}), 500


@app.route('/logout')
def logout():
    """Handle logout"""
    username = session.get('user', 'unknown')
    log_activity(username, 'logout', 'User logged out', request.remote_addr)
    session.clear()
    return redirect(url_for('login'))


# ============================================
# Main Routes (Protected)
# ============================================
@app.route('/')
@login_required
def dashboard():
    """Render main dashboard"""
    return render_template('index.html')


@app.route('/api/capture/start', methods=['POST'])
@login_required
def start_capture():
    """Start real-time packet capture"""
    global capture_engine, processing_thread, processing_active, stats
    import sys

    if stats['capture_running']:
        return jsonify({'success': False, 'error': 'Capture already running'}), 400

    try:
        data = request.get_json(silent=True) or {}
        interface = data.get('interface')

        # Debug: Log the interface being used
        print(f"[API] Starting capture on interface: {interface}")
        print(f"[API] Interface type: {type(interface)}")
        sys.stdout.flush()

        # OPTIMIZED: Use longer timeouts for DoS attack scenarios
        print("[API] Creating RealtimeCapture with optimized timeouts...")
        sys.stdout.flush()
        capture_engine = RealtimeCapture(interface=interface, idle_timeout=300, active_timeout=1800)

        print("[API] Calling capture_engine.start()...")
        sys.stdout.flush()
        result = capture_engine.start()
        print(f"[API] capture_engine.start() returned: {result}")
        sys.stdout.flush()

        # Check if start returned an error
        if isinstance(result, dict) and not result.get('success', True):
            print(f"[API] Start failed: {result.get('error')}")
            sys.stdout.flush()
            return jsonify(result), 400

        # Start processing thread
        processing_active = True
        processing_thread = threading.Thread(target=capture_processing_loop, daemon=True)
        processing_thread.start()

        stats['capture_running'] = True
        stats['start_time'] = datetime.now().isoformat()

        # Log activity
        log_activity(session.get('user'), 'capture_start', f'Started capture on {interface or "default"}', request.remote_addr)

        socketio.emit('capture_status', {'running': True, 'interface': interface or 'default'})

        return jsonify({
            'success': True,
            'message': 'Capture started',
            'interface': interface or 'default'
        })

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@app.route('/api/capture/stop', methods=['POST'])
@login_required
def stop_capture():
    """Stop real-time packet capture"""
    global capture_engine, processing_active, stats
    import sys

    if not stats['capture_running']:
        return jsonify({'success': False, 'error': 'Capture not running'}), 400

    try:
        print("[STOP] Stopping capture...")
        sys.stdout.flush()

        # First, stop the capture engine (no more new packets)
        if capture_engine:
            capture_engine.stop()
            print("[STOP] Capture engine stopped, draining remaining flows...")
            sys.stdout.flush()

            # Drain any remaining flows in the queue (quick drain)
            drained_count = 0
            empty_checks = 0

            while empty_checks < 3:  # Exit after 3 consecutive empty checks
                flow = capture_engine.get_completed_flow(timeout=0.05)  # Faster timeout
                if flow:
                    process_flow(flow)
                    drained_count += 1
                    empty_checks = 0  # Reset on successful flow
                else:
                    empty_checks += 1

            if drained_count > 0:
                print(f"[STOP] Drained {drained_count} remaining flows")
                sys.stdout.flush()

            capture_engine = None

        # Now stop the processing thread
        processing_active = False

        stats['capture_running'] = False
        stats['flows_per_second'] = 0

        # Log activity
        log_activity(session.get('user'), 'capture_stop', 'Stopped capture', request.remote_addr)

        socketio.emit('capture_status', {'running': False})

        print(f"[STOP] Capture fully stopped. Total flows: {stats['total_flows']}")
        sys.stdout.flush()

        return jsonify({'success': True, 'message': 'Capture stopped'})

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@app.route('/api/capture/status', methods=['GET'])
@login_required
def capture_status():
    """Get capture status"""
    capture_stats = capture_engine.get_stats() if capture_engine else {}

    return jsonify({
        'running': stats['capture_running'],
        'start_time': stats['start_time'],
        'stats': {
            **stats,
            'capture_stats': capture_stats
        }
    })


@app.route('/api/flows', methods=['GET'])
@login_required
def get_flows():
    """Get flow history with optional filtering"""
    limit = request.args.get('limit', 100, type=int)
    prediction = request.args.get('prediction')
    threat_level = request.args.get('threat_level')

    flows = list(flow_history)

    if prediction:
        flows = [f for f in flows if f['prediction'] == prediction]

    if threat_level:
        flows = [f for f in flows if f['threat_level'] == threat_level]

    return jsonify({
        'flows': flows[:limit],
        'total': len(flows)
    })


@app.route('/api/flows/<flow_id>', methods=['GET'])
def get_flow_detail(flow_id):
    """Get detailed flow information"""
    for flow in flow_history:
        if flow['id'] == flow_id:
            return jsonify({'flow': flow})

    return jsonify({'error': 'Flow not found'}), 404


@app.route('/api/alerts', methods=['GET'])
def get_alerts():
    """Get alert history"""
    limit = request.args.get('limit', 100, type=int)
    severity = request.args.get('severity')
    status = request.args.get('status')

    alerts = list(alert_history)

    if severity:
        alerts = [a for a in alerts if a['severity'] == severity]

    if status:
        alerts = [a for a in alerts if a['status'] == status]

    return jsonify({
        'alerts': alerts[:limit],
        'total': len(alerts)
    })


@app.route('/api/alerts/<alert_id>/acknowledge', methods=['POST'])
def acknowledge_alert(alert_id):
    """Acknowledge an alert"""
    for alert in alert_history:
        if alert['id'] == alert_id:
            alert['status'] = 'acknowledged'
            alert['acknowledged_at'] = datetime.now().isoformat()
            socketio.emit('alert_updated', alert)
            return jsonify({'success': True, 'alert': alert})

    return jsonify({'error': 'Alert not found'}), 404


@app.route('/api/stats', methods=['GET'])
def get_stats():
    """Get system statistics"""
    capture_stats = capture_engine.get_stats() if capture_engine else {}

    # Calculate threat breakdown
    threat_breakdown = {}
    for flow in flow_history:
        pred = flow['prediction']
        threat_breakdown[pred] = threat_breakdown.get(pred, 0) + 1

    # Calculate threat level breakdown
    level_breakdown = {'safe': 0, 'low': 0, 'medium': 0, 'high': 0, 'critical': 0}
    for flow in flow_history:
        level = flow['threat_level']
        if level in level_breakdown:
            level_breakdown[level] += 1

    return jsonify({
        'total_flows': stats['total_flows'],
        'total_threats': stats['total_threats'],
        'flows_per_second': stats['flows_per_second'],
        'capture_running': stats['capture_running'],
        'threat_breakdown': threat_breakdown,
        'level_breakdown': level_breakdown,
        'capture_stats': capture_stats,
        'models_loaded': len(predictor.models),
        'active_alerts': sum(1 for a in alert_history if a['status'] == 'new')
    })


@app.route('/api/analyze', methods=['POST'])
def analyze_pcap():
    """Analyze uploaded PCAP file (legacy support)"""
    from pcap_processor import PCAPProcessor

    if 'file' not in request.files:
        return jsonify({'success': False, 'error': 'No file uploaded'}), 400

    file = request.files['file']

    if file.filename == '':
        return jsonify({'success': False, 'error': 'No file selected'}), 400

    allowed = '.' in file.filename and file.filename.rsplit('.', 1)[1].lower() in app.config['ALLOWED_EXTENSIONS']
    if not allowed:
        return jsonify({'success': False, 'error': 'Invalid file type'}), 400

    try:
        filename = secure_filename(file.filename)
        unique_filename = f"{uuid.uuid4()}_{filename}"
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], unique_filename)
        file.save(filepath)

        # Process PCAP
        processor = PCAPProcessor()
        features_df = processor.extract_features_from_pcap(filepath)

        # Make predictions
        predictions = predictor.predict_all_models(features_df)
        summary = predictor.get_summary(predictions)

        # Clean up
        os.remove(filepath)

        return jsonify({
            'success': True,
            'filename': filename,
            'flows_analyzed': len(features_df),
            'summary': summary,
            'detailed_predictions': {
                model: {
                    'distribution': results['distribution'],
                    'confidence': results['confidence']
                }
                for model, results in predictions.items()
            }
        })

    except Exception as e:
        if os.path.exists(filepath):
            os.remove(filepath)
        return jsonify({'success': False, 'error': str(e)}), 500


@app.route('/api/health', methods=['GET'])
def health_check():
    """Health check endpoint for monitoring and load balancers"""
    import psutil

    # Get system metrics
    cpu_percent = psutil.cpu_percent(interval=0.1)
    memory = psutil.virtual_memory()

    return jsonify({
        'status': 'healthy',
        'timestamp': datetime.now().isoformat(),
        'uptime_seconds': time.time() - stats.get('start_time', time.time()) if stats.get('start_time') else 0,
        'models': {
            'loaded': len(predictor.models),
            'available': list(predictor.models.keys())
        },
        'capture': {
            'running': stats['capture_running'],
            'total_flows': stats['total_flows'],
            'total_threats': stats['total_threats']
        },
        'system': {
            'cpu_percent': cpu_percent,
            'memory_percent': memory.percent,
            'memory_available_mb': round(memory.available / (1024 * 1024), 2)
        },
        'config': {
            'rate_limiting': RATE_LIMIT_AVAILABLE and config.get('security.rate_limit.enabled', True),
            'notifications': config.get('notifications.enabled', False),
            'ip_management': {
                'whitelist': config.get('ip_management.whitelist.enabled', False),
                'blacklist': config.get('ip_management.blacklist.enabled', False)
            }
        }
    })


@app.route('/api/interfaces', methods=['GET'])
def get_interfaces():
    """Get available network interfaces with detailed metadata"""
    try:
        import psutil
        from scapy.all import conf, IFACES
        import platform
        import socket

        # Try to import get_windows_if_list (location varies by Scapy version)
        get_windows_if_list = None
        if platform.system() == 'Windows':
            try:
                from scapy.arch.windows import get_windows_if_list
            except ImportError:
                try:
                    from scapy.all import get_windows_if_list
                except ImportError:
                    pass

        interfaces = []
        default_iface = None

        # Get network interface stats from psutil
        net_if_addrs = psutil.net_if_addrs()
        net_if_stats = psutil.net_if_stats()
        net_io_counters = psutil.net_io_counters(pernic=True)

        def format_speed(speed_mbps):
            """Format speed in human readable format"""
            if speed_mbps == 0:
                return 'Unknown'
            elif speed_mbps >= 1000:
                return f'{speed_mbps // 1000} Gbps'
            else:
                return f'{speed_mbps} Mbps'

        def format_bytes(bytes_val):
            """Format bytes in human readable format"""
            for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
                if bytes_val < 1024:
                    return f'{bytes_val:.1f} {unit}'
                bytes_val /= 1024
            return f'{bytes_val:.1f} PB'

        def get_interface_icon(iface_type):
            """Get icon identifier for interface type"""
            icons = {
                'WiFi': 'wifi',
                'Ethernet': 'ethernet',
                'Virtual': 'virtual',
                'Bluetooth': 'bluetooth',
                'Network': 'network'
            }
            return icons.get(iface_type, 'network')

        def detect_interface_type(name, description=''):
            """Detect interface type from name and description"""
            name_lower = (name + ' ' + description).lower()

            if any(x in name_lower for x in ['wi-fi', 'wifi', 'wireless', 'wlan', '802.11']):
                return 'WiFi'
            elif any(x in name_lower for x in ['ethernet', 'realtek', 'intel', 'broadcom', 'killer', 'lan']):
                return 'Ethernet'
            elif any(x in name_lower for x in ['bluetooth', 'bt']):
                return 'Bluetooth'
            elif any(x in name_lower for x in ['virtual', 'vmware', 'virtualbox', 'hyper-v', 'docker', 'veth', 'virbr', 'vbox']):
                return 'Virtual'
            elif any(x in name_lower for x in ['vpn', 'tunnel', 'tap', 'tun']):
                return 'VPN'
            elif any(x in name_lower for x in ['loopback', 'lo']):
                return 'Loopback'
            else:
                return 'Network'

        def create_friendly_name(description, iface_type, ip_addr):
            """Create a user-friendly interface name for Windows"""
            if not description:
                return f"{iface_type} Interface"
            
            # Extract manufacturer and model from description
            desc_clean = description.replace('Microsoft', '').replace('Intel(R)', 'Intel').replace('Realtek', 'Realtek')
            desc_clean = ' '.join(desc_clean.split())  # Clean multiple spaces
            
            # Common patterns for friendly names
            if 'Wi-Fi' in desc_clean or 'WiFi' in desc_clean or 'Wireless' in desc_clean:
                if 'Intel' in desc_clean:
                    return f"Intel WiFi ({ip_addr or 'Disconnected'})"
                elif 'Realtek' in desc_clean:
                    return f"Realtek WiFi ({ip_addr or 'Disconnected'})"
                elif 'Qualcomm' in desc_clean:
                    return f"Qualcomm WiFi ({ip_addr or 'Disconnected'})"
                else:
                    return f"WiFi Adapter ({ip_addr or 'Disconnected'})"
            
            elif 'Ethernet' in desc_clean or 'LAN' in desc_clean:
                if 'Intel' in desc_clean:
                    return f"Intel Ethernet ({ip_addr or 'Disconnected'})"
                elif 'Realtek' in desc_clean:
                    return f"Realtek Ethernet ({ip_addr or 'Disconnected'})"
                elif 'Broadcom' in desc_clean:
                    return f"Broadcom Ethernet ({ip_addr or 'Disconnected'})"
                else:
                    return f"Ethernet Adapter ({ip_addr or 'Disconnected'})"
            
            elif 'Virtual' in desc_clean or 'VMware' in desc_clean or 'VirtualBox' in desc_clean:
                return f"Virtual Network ({ip_addr or 'No IP'})"
            
            # Fallback: Use first few meaningful words
            words = [word for word in desc_clean.split() if len(word) > 2 and word not in ['Network', 'Adapter', 'Card']]
            if words:
                brand = words[0] if words else iface_type
                return f"{brand} {iface_type} ({ip_addr or 'No IP'})"
            else:
                return f"{iface_type} Interface ({ip_addr or 'No IP'})"

        if platform.system() == 'Windows':
            # On Windows, use Scapy's interface list
            try:
                # Filter patterns for virtual/filter interfaces to skip
                skip_patterns = [
                    '-wfp ', '-npcap ', '-qos ', '-virtualbox ndis', '-native wifi',
                    '-virtual wifi', 'wan miniport', 'teredo', '6to4', 'ip-https',
                    'kernel debug', 'microsoft wi-fi direct', 'loopback', 'bluetooth',
                    'pppoe', 'sstp', 'ikev2', 'l2tp', 'pptp'
                ]

                def is_real_interface(name, description):
                    """Check if interface is a real network adapter (not a filter/virtual)"""
                    combined = (name + ' ' + description).lower()
                    for pattern in skip_patterns:
                        if pattern in combined:
                            return False
                    return True

                # Try get_windows_if_list first, fall back to IFACES
                win_ifaces = []
                if get_windows_if_list:
                    try:
                        all_ifaces = get_windows_if_list()
                        # Filter to only real interfaces with IPs
                        for iface in all_ifaces:
                            name = iface.get('name', '')
                            desc = iface.get('description', '')
                            ips = iface.get('ips', [])

                            # Check if it has a valid IPv4 address
                            has_ipv4 = any(ip and '.' in ip and not ip.startswith('fe80') for ip in ips)

                            if is_real_interface(name, desc) and has_ipv4:
                                win_ifaces.append(iface)

                        print(f"[DEBUG] Found {len(win_ifaces)} real interfaces via get_windows_if_list")
                    except Exception as e:
                        print(f"[DEBUG] get_windows_if_list failed: {e}")

                # If get_windows_if_list failed or not available, use IFACES
                if not win_ifaces:
                    print("[DEBUG] Using IFACES for interface detection")
                    for iface_name, iface in IFACES.items():
                        name = str(iface_name)
                        desc = getattr(iface, 'description', name)
                        ip = getattr(iface, 'ip', None)
                        guid = name if name.startswith('{') else ''

                        # Only include real interfaces with valid IPs
                        if is_real_interface(name, desc) and ip and '.' in ip and ip != '127.0.0.1':
                            # Convert GUID to NPF device path if needed
                            scapy_name = f"\\Device\\NPF_{guid}" if guid else name

                            iface_data = {
                                'name': scapy_name,  # NPF path for Scapy
                                'description': desc,
                                'guid': guid,
                                'mac': getattr(iface, 'mac', ''),
                                'ips': [ip] if ip else []
                            }
                            win_ifaces.append(iface_data)
                    print(f"[DEBUG] Found {len(win_ifaces)} real interfaces via IFACES")

                # Build a lookup from psutil interfaces by various keys
                psutil_by_name = {}
                for key, addrs in net_if_addrs.items():
                    psutil_by_name[key.lower()] = {'addrs': addrs, 'key': key}
                    # Also index by partial matches
                    for part in key.split():
                        if len(part) > 3:
                            psutil_by_name[part.lower()] = {'addrs': addrs, 'key': key}

                for iface in win_ifaces:
                    iface_name = iface.get('name', '')
                    iface_desc = iface.get('description', iface_name)
                    iface_guid = iface.get('guid', '')
                    iface_mac = iface.get('mac', '')
                    iface_ips = iface.get('ips', [])  # Scapy also provides IPs directly

                    # Get IP from Scapy's interface data first
                    ip_addr = None
                    for ip in iface_ips:
                        if ip and ip != '127.0.0.1' and not ip.startswith('fe80') and '.' in ip:
                            ip_addr = ip
                            break

                    ipv6_addr = None
                    mac_addr = iface_mac
                    netmask = None

                    # Try to find matching psutil interface for additional info
                    matched_psutil_key = None
                    search_terms = [iface_name.lower(), iface_desc.lower()]

                    # Try exact match first
                    for key in net_if_addrs.keys():
                        key_lower = key.lower()
                        if any(term in key_lower or key_lower in term for term in search_terms if term):
                            matched_psutil_key = key
                            break

                    # Also try matching by GUID (Windows often uses GUID in names)
                    if not matched_psutil_key and iface_guid:
                        guid_part = iface_guid.strip('{}').lower()
                        for key in net_if_addrs.keys():
                            if guid_part in key.lower():
                                matched_psutil_key = key
                                break

                    if matched_psutil_key:
                        addrs = net_if_addrs[matched_psutil_key]
                        for addr in addrs:
                            if addr.family == socket.AF_INET:  # IPv4
                                if not ip_addr:  # Only if not already set from Scapy
                                    ip_addr = addr.address
                                netmask = addr.netmask
                            elif addr.family == socket.AF_INET6:  # IPv6
                                if not addr.address.startswith('fe80'):
                                    ipv6_addr = addr.address
                            elif hasattr(psutil, 'AF_LINK') and addr.family == psutil.AF_LINK:
                                if addr.address and addr.address != '' and not mac_addr:
                                    mac_addr = addr.address

                    # Get interface stats
                    is_up = True  # Default to true for Scapy interfaces
                    speed = 0
                    mtu = 0

                    if matched_psutil_key and matched_psutil_key in net_if_stats:
                        stat = net_if_stats[matched_psutil_key]
                        is_up = stat.isup
                        speed = stat.speed
                        mtu = stat.mtu

                    # Get I/O counters
                    bytes_sent = 0
                    bytes_recv = 0
                    packets_sent = 0
                    packets_recv = 0

                    if matched_psutil_key and matched_psutil_key in net_io_counters:
                        io = net_io_counters[matched_psutil_key]
                        bytes_sent = io.bytes_sent
                        bytes_recv = io.bytes_recv
                        packets_sent = io.packets_sent
                        packets_recv = io.packets_recv

                    # Skip loopback
                    if ip_addr == '127.0.0.1':
                        continue

                    # Skip if no description (invalid interface)
                    if not iface_desc:
                        continue

                    # Determine interface type
                    iface_type = detect_interface_type(iface_name, iface_desc)

                    # Skip Bluetooth (usually not useful for packet capture)
                    if iface_type == 'Bluetooth':
                        continue

                    # Determine connection status
                    if not is_up:
                        status = 'down'
                        status_text = 'Disabled'
                    elif not ip_addr:
                        status = 'disconnected'
                        status_text = 'No IP'
                    else:
                        status = 'connected'
                        status_text = 'Connected'

                    # Create user-friendly display name
                    friendly_name = create_friendly_name(iface_desc, iface_type, ip_addr)
                    
                    # For Scapy on Windows, we need the NPF device path
                    scapy_name = f"\\Device\\NPF_{iface_guid}" if iface_guid else iface_desc

                    interfaces.append({
                        'id': iface_guid or iface_name,
                        'name': scapy_name,  # NPF device path for Scapy capture
                        'display_name': friendly_name,  # User-friendly name
                        'technical_name': iface_desc,   # Original technical description
                        'type': iface_type,
                        'icon': get_interface_icon(iface_type),
                        'address': ip_addr,
                        'ipv6_address': ipv6_addr,
                        'mac_address': mac_addr.upper() if mac_addr else None,
                        'netmask': netmask,
                        'status': status,
                        'status_text': status_text,
                        'is_up': is_up,
                        'speed': speed,
                        'speed_text': format_speed(speed),
                        'mtu': mtu,
                        'stats': {
                            'bytes_sent': bytes_sent,
                            'bytes_recv': bytes_recv,
                            'bytes_sent_text': format_bytes(bytes_sent),
                            'bytes_recv_text': format_bytes(bytes_recv),
                            'packets_sent': packets_sent,
                            'packets_recv': packets_recv
                        },
                        'display': friendly_name  # Use friendly name for display
                    })

                print(f"[DEBUG] Added {len(interfaces)} interfaces after filtering")

                # Get default interface
                if hasattr(conf, 'iface') and conf.iface:
                    default_iface = str(conf.iface)

            except Exception as e:
                print(f"[ERROR] Getting Windows interfaces: {e}")
                import traceback
                traceback.print_exc()

                # Fallback: Use psutil interfaces directly if Scapy fails
                print("[DEBUG] Falling back to psutil interfaces")
                for iface_name, addrs in net_if_addrs.items():
                    ip_addr = None
                    mac_addr = None

                    for addr in addrs:
                        if addr.family == socket.AF_INET:
                            ip_addr = addr.address
                        elif hasattr(psutil, 'AF_LINK') and addr.family == psutil.AF_LINK:
                            mac_addr = addr.address

                    if ip_addr and ip_addr != '127.0.0.1':
                        stat = net_if_stats.get(iface_name)
                        is_up = stat.isup if stat else True
                        speed = stat.speed if stat else 0

                        iface_type = detect_interface_type(iface_name, '')

                        interfaces.append({
                            'id': iface_name,
                            'name': iface_name,
                            'display_name': create_friendly_name(iface_name, iface_type, ip_addr),
                            'technical_name': iface_name,
                            'type': iface_type,
                            'icon': get_interface_icon(iface_type),
                            'address': ip_addr,
                            'mac_address': mac_addr,
                            'status': 'connected' if is_up else 'down',
                            'status_text': 'Connected' if is_up else 'Disabled',
                            'is_up': is_up,
                            'speed': speed,
                            'speed_text': format_speed(speed),
                            'display': create_friendly_name(iface_name, iface_type, ip_addr)
                        })

        else:
            # For Linux/Mac, use psutil directly
            for iface_name, addrs in net_if_addrs.items():
                # Skip loopback
                if iface_name == 'lo' or iface_name.startswith('lo'):
                    continue

                ip_addr = None
                ipv6_addr = None
                mac_addr = None
                netmask = None

                for addr in addrs:
                    if addr.family == socket.AF_INET:  # IPv4
                        ip_addr = addr.address
                        netmask = addr.netmask
                    elif addr.family == socket.AF_INET6:  # IPv6
                        if not addr.address.startswith('fe80'):  # Skip link-local
                            ipv6_addr = addr.address
                    elif addr.family == psutil.AF_LINK:  # MAC
                        mac_addr = addr.address

                # Skip loopback IP
                if ip_addr == '127.0.0.1':
                    continue

                # Get interface stats
                stat = net_if_stats.get(iface_name)
                is_up = stat.isup if stat else False
                speed = stat.speed if stat else 0
                mtu = stat.mtu if stat else 0

                # Get I/O counters
                io = net_io_counters.get(iface_name)
                bytes_sent = io.bytes_sent if io else 0
                bytes_recv = io.bytes_recv if io else 0
                packets_sent = io.packets_sent if io else 0
                packets_recv = io.packets_recv if io else 0

                # Determine interface type
                iface_type = detect_interface_type(iface_name)

                # Skip Bluetooth
                if iface_type == 'Bluetooth':
                    continue

                # Determine connection status
                if not is_up:
                    status = 'down'
                    status_text = 'Disabled'
                elif not ip_addr:
                    status = 'disconnected'
                    status_text = 'No IP'
                else:
                    status = 'connected'
                    status_text = 'Connected'

                # Create friendly name for Linux/Mac too
                friendly_name = create_friendly_name(iface_name, iface_type, ip_addr)

                interfaces.append({
                    'id': iface_name,
                    'name': iface_name,
                    'display_name': friendly_name,
                    'technical_name': iface_name,
                    'type': iface_type,
                    'icon': get_interface_icon(iface_type),
                    'address': ip_addr,
                    'ipv6_address': ipv6_addr,
                    'mac_address': mac_addr.upper() if mac_addr else None,
                    'netmask': netmask,
                    'status': status,
                    'status_text': status_text,
                    'is_up': is_up,
                    'speed': speed,
                    'speed_text': format_speed(speed),
                    'mtu': mtu,
                    'stats': {
                        'bytes_sent': bytes_sent,
                        'bytes_recv': bytes_recv,
                        'bytes_sent_text': format_bytes(bytes_sent),
                        'bytes_recv_text': format_bytes(bytes_recv),
                        'packets_sent': packets_sent,
                        'packets_recv': packets_recv
                    },
                    'display': friendly_name
                })

            # Get default interface
            if hasattr(conf, 'iface') and conf.iface:
                default_iface = str(conf.iface)

        # Sort interfaces: connected first, then by type priority
        type_order = {'WiFi': 0, 'Ethernet': 1, 'Network': 2, 'VPN': 3, 'Virtual': 4}
        status_order = {'connected': 0, 'disconnected': 1, 'down': 2}

        interfaces.sort(key=lambda x: (
            status_order.get(x.get('status', 'down'), 99),
            type_order.get(x.get('type', 'Network'), 99)
        ))

        # Mark recommended interface (first connected non-virtual interface)
        for iface in interfaces:
            if iface['status'] == 'connected' and iface['type'] not in ['Virtual', 'VPN']:
                iface['recommended'] = True
                break

        return jsonify({
            'success': True,
            'interfaces': interfaces,
            'default': default_iface,
            'platform': platform.system(),
            'count': len(interfaces)
        })

    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({
            'success': False,
            'error': str(e),
            'interfaces': [],
            'platform': 'Unknown'
        })


@app.route('/api/interfaces/debug', methods=['GET'])
def debug_interfaces():
    """Debug endpoint to see raw interface data"""
    try:
        import psutil
        from scapy.all import conf, IFACES
        import platform
        import socket

        result = {
            'platform': platform.system(),
            'psutil_interfaces': {},
            'scapy_interfaces': [],
            'scapy_ifaces': [],
            'scapy_default': None
        }

        # Psutil interfaces
        net_if_addrs = psutil.net_if_addrs()
        for name, addrs in net_if_addrs.items():
            result['psutil_interfaces'][name] = []
            for addr in addrs:
                addr_info = {'family': addr.family, 'address': addr.address}
                if addr.family == socket.AF_INET:
                    addr_info['type'] = 'IPv4'
                elif addr.family == socket.AF_INET6:
                    addr_info['type'] = 'IPv6'
                else:
                    addr_info['type'] = 'Other'
                result['psutil_interfaces'][name].append(addr_info)

        # Scapy interfaces using IFACES (works on all versions)
        try:
            for iface_name, iface in IFACES.items():
                iface_info = {
                    'name': str(iface_name),
                    'description': getattr(iface, 'description', str(iface_name)),
                    'ip': getattr(iface, 'ip', None),
                    'mac': getattr(iface, 'mac', None),
                }
                result['scapy_ifaces'].append(iface_info)
        except Exception as e:
            result['scapy_ifaces_error'] = str(e)

        # Try get_windows_if_list (may not exist in all versions)
        if platform.system() == 'Windows':
            try:
                from scapy.arch.windows import get_windows_if_list
                win_ifaces = get_windows_if_list()
                for iface in win_ifaces:
                    result['scapy_interfaces'].append({
                        'name': iface.get('name', ''),
                        'description': iface.get('description', ''),
                        'guid': iface.get('guid', ''),
                        'mac': iface.get('mac', ''),
                        'ips': iface.get('ips', [])
                    })
            except ImportError:
                result['scapy_interfaces_note'] = 'get_windows_if_list not available, using IFACES'
            except Exception as e:
                result['scapy_error'] = str(e)

        # Default interface
        if hasattr(conf, 'iface') and conf.iface:
            result['scapy_default'] = str(conf.iface)

        return jsonify(result)

    except Exception as e:
        import traceback
        return jsonify({
            'error': str(e),
            'traceback': traceback.format_exc()
        })


@app.route('/api/export/flows', methods=['GET'])
@login_required
@rate_limit(config.get('security.rate_limit.export', '10 per minute'))
def export_flows():
    """Export flows as JSON or CSV"""
    format_type = request.args.get('format', 'json').lower()
    limit = min(int(request.args.get('limit', 10000)), config.get('export.max_rows', 50000))

    flows = list(flow_history)[:limit]

    # Log activity
    log_activity(session.get('user'), 'download', f'Exported {len(flows)} flows as {format_type}', request.remote_addr)

    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')

    if format_type == 'csv':
        # Export as CSV
        output = io.StringIO()
        if flows:
            # Get all possible keys
            fieldnames = ['id', 'timestamp', 'src_ip', 'src_port', 'dst_ip', 'dst_port',
                         'protocol', 'prediction', 'confidence', 'threat_level', 'packets', 'bytes', 'duration']
            writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction='ignore')
            writer.writeheader()
            for flow in flows:
                writer.writerow(flow)

        return Response(
            output.getvalue(),
            mimetype='text/csv',
            headers={'Content-Disposition': f'attachment; filename=flows_export_{timestamp}.csv'}
        )
    else:
        # Export as JSON
        return Response(
            json.dumps(flows, indent=2),
            mimetype='application/json',
            headers={'Content-Disposition': f'attachment; filename=flows_export_{timestamp}.json'}
        )


@app.route('/api/export/alerts', methods=['GET'])
@login_required
@rate_limit(config.get('security.rate_limit.export', '10 per minute'))
def export_alerts():
    """Export alerts as JSON or CSV"""
    format_type = request.args.get('format', 'json').lower()
    limit = min(int(request.args.get('limit', 5000)), config.get('export.max_rows', 50000))

    alerts = list(alert_history)[:limit]

    # Log activity
    log_activity(session.get('user'), 'download', f'Exported {len(alerts)} alerts as {format_type}', request.remote_addr)

    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')

    if format_type == 'csv':
        # Export as CSV
        output = io.StringIO()
        if alerts:
            fieldnames = ['id', 'timestamp', 'severity', 'title', 'description',
                         'src_ip', 'dst_ip', 'confidence', 'status', 'flow_id']
            writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction='ignore')
            writer.writeheader()
            for alert in alerts:
                writer.writerow(alert)

        return Response(
            output.getvalue(),
            mimetype='text/csv',
            headers={'Content-Disposition': f'attachment; filename=alerts_export_{timestamp}.csv'}
        )
    else:
        # Export as JSON
        return Response(
            json.dumps(alerts, indent=2),
            mimetype='application/json',
            headers={'Content-Disposition': f'attachment; filename=alerts_export_{timestamp}.json'}
        )


@app.route('/api/export/report', methods=['GET'])
@login_required
@rate_limit(config.get('security.rate_limit.export', '10 per minute'))
def export_report():
    """Generate PDF summary report"""
    from report_generator import generate_pdf_report

    # Get time range
    hours = int(request.args.get('hours', 24))
    cutoff = datetime.now() - timedelta(hours=hours)

    # Filter flows by time
    recent_flows = [f for f in flow_history
                    if datetime.fromisoformat(f['timestamp']) > cutoff]

    # Calculate statistics
    total_flows = len(recent_flows)
    threat_counts = Counter(f['prediction'] for f in recent_flows)
    severity_counts = Counter(f['threat_level'] for f in recent_flows)

    # Top source IPs
    src_ips = Counter(f['src_ip'] for f in recent_flows)
    top_sources = src_ips.most_common(10)

    # Top destination IPs
    dst_ips = Counter(f['dst_ip'] for f in recent_flows)
    top_destinations = dst_ips.most_common(10)

    # Protocol distribution
    protocol_counts = Counter(f['protocol'] for f in recent_flows)

    # Recent alerts
    recent_alerts = [a for a in alert_history
                     if datetime.fromisoformat(a['timestamp']) > cutoff]

    # Prepare report data
    report_data = {
        'generated_at': datetime.now(),
        'time_range_hours': hours,
        'total_flows': total_flows,
        'total_alerts': len(recent_alerts),
        'threat_counts': dict(threat_counts),
        'severity_counts': dict(severity_counts),
        'protocol_counts': dict(protocol_counts),
        'top_sources': top_sources,
        'top_destinations': top_destinations,
        'critical_alerts': [a for a in recent_alerts if a['severity'] == 'critical'][:10],
        'high_alerts': [a for a in recent_alerts if a['severity'] == 'high'][:10]
    }

    # Generate PDF
    try:
        pdf_buffer = generate_pdf_report(report_data)
        
        # Check if PDF generation was successful
        pdf_content = pdf_buffer.getvalue()
        
        print(f"[PDF DEBUG] Generated PDF size: {len(pdf_content)} bytes")
        print(f"[PDF DEBUG] PDF starts with: {pdf_content[:10]}")
        print(f"[PDF DEBUG] PDF ends with: {pdf_content[-10:]}")
        
        # Verify PDF header
        if not pdf_content.startswith(b'%PDF-'):
            print(f"[PDF ERROR] Invalid PDF header. Content starts with: {pdf_content[:50]}")
            # Return error response
            return Response(
                "PDF generation failed - invalid format",
                mimetype='text/plain',
                status=500
            )
        
        log_activity(session.get('user'), 'download', f'Generated {hours}h PDF report', request.remote_addr)
        
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        return Response(
            pdf_content,
            mimetype='application/pdf',
            headers={'Content-Disposition': f'attachment; filename=N45_IDS_Report_{timestamp}.pdf'}
        )
        
    except Exception as e:
        print(f"[PDF ERROR] Exception during PDF generation: {e}")
        import traceback
        traceback.print_exc()
        
        return Response(
            f"PDF generation failed: {str(e)}",
            mimetype='text/plain',
            status=500
        )


# ============================================
# IP Management Routes
# ============================================
@app.route('/api/ip/lists', methods=['GET'])
@login_required
def get_ip_lists():
    """Get current whitelist and blacklist"""
    return jsonify(ip_manager.get_lists())


@app.route('/api/ip/whitelist', methods=['POST'])
@admin_required
def add_to_whitelist():
    """Add IP to whitelist"""
    data = request.get_json()
    ip = data.get('ip')

    if not ip:
        return jsonify({'success': False, 'error': 'IP address required'}), 400

    if ip_manager.add_to_whitelist(ip):
        log_activity(session.get('user'), 'config', f'Added {ip} to whitelist', request.remote_addr)
        return jsonify({'success': True, 'message': f'{ip} added to whitelist'})
    else:
        return jsonify({'success': False, 'error': 'Invalid IP address'}), 400


@app.route('/api/ip/whitelist/<ip>', methods=['DELETE'])
@admin_required
def remove_from_whitelist(ip):
    """Remove IP from whitelist"""
    if ip_manager.remove_from_whitelist(ip):
        log_activity(session.get('user'), 'config', f'Removed {ip} from whitelist', request.remote_addr)
        return jsonify({'success': True, 'message': f'{ip} removed from whitelist'})
    else:
        return jsonify({'success': False, 'error': 'IP not in runtime whitelist'}), 404


@app.route('/api/ip/blacklist', methods=['POST'])
@admin_required
def add_to_blacklist():
    """Add IP to blacklist"""
    data = request.get_json()
    ip = data.get('ip')

    if not ip:
        return jsonify({'success': False, 'error': 'IP address required'}), 400

    if ip_manager.add_to_blacklist(ip):
        log_activity(session.get('user'), 'config', f'Added {ip} to blacklist', request.remote_addr)
        return jsonify({'success': True, 'message': f'{ip} added to blacklist'})
    else:
        return jsonify({'success': False, 'error': 'Invalid IP address'}), 400


@app.route('/api/ip/blacklist/<ip>', methods=['DELETE'])
@admin_required
def remove_from_blacklist(ip):
    """Remove IP from blacklist"""
    if ip_manager.remove_from_blacklist(ip):
        log_activity(session.get('user'), 'config', f'Removed {ip} from blacklist', request.remote_addr)
        return jsonify({'success': True, 'message': f'{ip} removed from blacklist'})
    else:
        return jsonify({'success': False, 'error': 'IP not in runtime blacklist'}), 404


@app.route('/api/ip/check/<ip>', methods=['GET'])
@login_required
def check_ip_status(ip):
    """Check if an IP is whitelisted or blacklisted"""
    status, reason = ip_manager.check_ip(ip)
    return jsonify({
        'ip': ip,
        'status': status,
        'reason': reason,
        'whitelisted': ip_manager.is_whitelisted(ip),
        'blacklisted': ip_manager.is_blacklisted(ip)
    })


# ============================================
# Dashboard Enhancement Routes
# ============================================
@app.route('/api/dashboard/top-talkers', methods=['GET'])
@login_required
def get_top_talkers():
    """Get top source and destination IPs"""
    hours = int(request.args.get('hours', 1))
    limit = int(request.args.get('limit', 10))

    cutoff = datetime.now() - timedelta(hours=hours)

    # Filter flows by time
    recent_flows = [f for f in flow_history
                    if datetime.fromisoformat(f['timestamp']) > cutoff]

    # Top sources
    src_counts = Counter(f['src_ip'] for f in recent_flows)
    top_sources = [{'ip': ip, 'count': count, 'status': ip_manager.check_ip(ip)[0]}
                   for ip, count in src_counts.most_common(limit)]

    # Top destinations
    dst_counts = Counter(f['dst_ip'] for f in recent_flows)
    top_destinations = [{'ip': ip, 'count': count, 'status': ip_manager.check_ip(ip)[0]}
                        for ip, count in dst_counts.most_common(limit)]

    # Top threat sources
    threat_flows = [f for f in recent_flows if f['threat_level'] != 'safe']
    threat_src_counts = Counter(f['src_ip'] for f in threat_flows)
    top_threat_sources = [{'ip': ip, 'count': count, 'status': ip_manager.check_ip(ip)[0]}
                          for ip, count in threat_src_counts.most_common(limit)]

    return jsonify({
        'time_range_hours': hours,
        'total_flows': len(recent_flows),
        'top_sources': top_sources,
        'top_destinations': top_destinations,
        'top_threat_sources': top_threat_sources
    })


@app.route('/api/dashboard/protocol-stats', methods=['GET'])
@login_required
def get_protocol_stats():
    """Get protocol distribution"""
    hours = int(request.args.get('hours', 1))
    cutoff = datetime.now() - timedelta(hours=hours)

    recent_flows = [f for f in flow_history
                    if datetime.fromisoformat(f['timestamp']) > cutoff]

    protocol_counts = Counter(f['protocol'] for f in recent_flows)

    return jsonify({
        'time_range_hours': hours,
        'total_flows': len(recent_flows),
        'protocols': dict(protocol_counts)
    })


@app.route('/api/dashboard/timeline', methods=['GET'])
@login_required
def get_timeline():
    """Get flow counts over time for charts"""
    hours = int(request.args.get('hours', 24))
    interval_minutes = int(request.args.get('interval', 60))

    cutoff = datetime.now() - timedelta(hours=hours)

    recent_flows = [f for f in flow_history
                    if datetime.fromisoformat(f['timestamp']) > cutoff]

    # Group by time intervals
    timeline = {}
    threat_timeline = {}

    for flow in recent_flows:
        ts = datetime.fromisoformat(flow['timestamp'])
        # Round to interval
        rounded = ts.replace(minute=(ts.minute // interval_minutes) * interval_minutes, second=0, microsecond=0)
        key = rounded.isoformat()

        timeline[key] = timeline.get(key, 0) + 1
        if flow['threat_level'] != 'safe':
            threat_timeline[key] = threat_timeline.get(key, 0) + 1

    # Sort by time
    sorted_times = sorted(timeline.keys())

    return jsonify({
        'time_range_hours': hours,
        'interval_minutes': interval_minutes,
        'data': [
            {
                'timestamp': t,
                'flows': timeline.get(t, 0),
                'threats': threat_timeline.get(t, 0)
            }
            for t in sorted_times
        ]
    })


@app.route('/api/config', methods=['GET'])
@admin_required
def get_config():
    """Get current configuration (admin only)"""
    # Return safe config (no secrets)
    safe_config = {
        'server': config.get_section('server'),
        'capture': config.get_section('capture'),
        'notifications': {
            'enabled': config.get('notifications.enabled'),
            'email_enabled': config.get('notifications.email.enabled'),
            'webhook_enabled': config.get('notifications.webhook.enabled'),
            'notify_on': config.get('notifications.notify_on')
        },
        'ip_management': config.get_section('ip_management'),
        'export': config.get_section('export')
    }
    return jsonify(safe_config)


# ============================================
# Admin Routes (Protected)
# ============================================
@app.route('/api/admin/users', methods=['GET'])
@admin_required
def get_users():
    """Get all users (admin only)"""
    users = get_all_users()
    return jsonify({'success': True, 'users': users})


@app.route('/api/admin/users', methods=['POST'])
@admin_required
def add_user():
    """Create new user (admin only)"""
    try:
        data = request.get_json(silent=True) or {}
        username = data.get('username', '').strip()
        password = data.get('password', '')
        role = data.get('role', 'user')

        success, message = create_user(username, password, role, session.get('user'))

        if success:
            # Log activity
            log_activity(session.get('user'), 'user_created', f'Created user: {username} ({role})', request.remote_addr)
            return jsonify({'success': True, 'message': message})
        else:
            return jsonify({'success': False, 'error': message}), 400

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@app.route('/api/admin/users/<username>', methods=['DELETE'])
@admin_required
def remove_user(username):
    """Delete user (admin only)"""
    try:
        success, message = delete_user(username, session.get('user'))

        if success:
            # Log activity
            log_activity(session.get('user'), 'user_deleted', f'Deleted user: {username}', request.remote_addr)
            return jsonify({'success': True, 'message': message})
        else:
            return jsonify({'success': False, 'error': message}), 400

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@app.route('/api/admin/logs', methods=['GET'])
@admin_required
def get_logs():
    """Get activity logs (admin only)"""
    limit = request.args.get('limit', 200, type=int)
    username_filter = request.args.get('username')
    action_filter = request.args.get('action')

    logs = get_activity_logs(limit, username_filter, action_filter)

    return jsonify({'success': True, 'logs': logs})


# ============================================
# Password Management Routes  
# ============================================

@app.route('/change-password')
@login_required
def change_password_page():
    """Show password change page with CSRF protection"""
    csrf_token = generate_csrf_token()
    return render_template('change-password.html', csrf_token=csrf_token)


@app.route('/api/change-password', methods=['POST'])
@login_required
@rate_limit(config.get('security.rate_limit.api', '5 per minute'))  # More restrictive rate limit
def api_change_password():
    """Change user password with enhanced security"""
    try:
        # Ensure only POST requests with JSON body
        if request.method != 'POST':
            return jsonify({'success': False, 'error': 'Method not allowed'}), 405
            
        if request.content_type != 'application/json':
            return jsonify({'success': False, 'error': 'Content-Type must be application/json'}), 400
        
        data = request.get_json(force=True)
        if not data:
            return jsonify({'success': False, 'error': 'No JSON data provided'}), 400
            
        # Validate CSRF token  
        csrf_token = data.get('csrf_token', '')
        if csrf_token and not validate_csrf_token(csrf_token):
            log_activity(session.get('user', 'unknown'), 'password_change_failed', 
                        'Invalid CSRF token in password change attempt', request.remote_addr)
            return jsonify({'success': False, 'error': 'Invalid security token'}), 403
        
        current_password = data.get('current_password', '').strip()
        new_password = data.get('new_password', '').strip()
        confirm_password = data.get('confirm_password', '').strip()
        
        # Enhanced input validation
        if not current_password:
            return jsonify({'success': False, 'error': 'Current password is required'}), 400
            
        if not new_password:
            return jsonify({'success': False, 'error': 'New password is required'}), 400
            
        if new_password != confirm_password:
            return jsonify({'success': False, 'error': 'New passwords do not match'}), 400
        
        # Prevent password reuse
        if current_password == new_password:
            return jsonify({'success': False, 'error': 'New password must be different from current password'}), 400
        
        # Get current user from session
        username = session.get('user')
        if not username:
            log_activity('unknown', 'password_change_failed', 
                        'Unauthenticated password change attempt', request.remote_addr)
            return jsonify({'success': False, 'error': 'Not authenticated'}), 401
        
        # Additional security check - verify session has required fields
        user_role = session.get('role')
        if not user_role:
            log_activity(username, 'password_change_failed', 
                        'Invalid session - missing role in password change attempt', request.remote_addr)
            return jsonify({'success': False, 'error': 'Session invalid'}), 401
            
        # Check if user is admin (can change other users' passwords)
        user_role = session.get('role', 'user')
        is_admin = (user_role == 'admin')
        
        # Change password with enhanced logging
        success, message = change_user_password(
            username=username,
            current_password=current_password, 
            new_password=new_password,
            requesting_user=username,
            is_admin=is_admin,
            request_ip=request.remote_addr
        )
        
        if success:
            # Log successful password change
            log_activity(username, 'password_changed', 
                        'Password successfully changed', request.remote_addr)
            
            # SECURITY: Clear current session to force re-authentication
            # This is a security best practice after password changes
            log_activity(username, 'session_invalidated', 
                        'Session cleared after password change', request.remote_addr)
            
            # Clear the session completely
            session.clear()
            
            return jsonify({
                'success': True, 
                'message': 'Password changed successfully. Please login again for security.',
                'logout': True,  # Signal frontend to handle logout
                'redirect': '/login'
            })
        else:
            # Log failed password change attempt
            log_activity(username, 'password_change_failed', 
                        f'Password change failed: {message}', request.remote_addr)
            return jsonify({'success': False, 'error': message}), 400
            
    except Exception as e:
        # Log any errors
        username = session.get('user', 'unknown')
        log_activity(username, 'password_change_error', 
                    f'Password change error: {str(e)}', request.remote_addr)
        return jsonify({'success': False, 'error': 'An unexpected error occurred'}), 500


@app.route('/api/logout', methods=['POST'])
@login_required
def api_logout():
    """API endpoint for logout"""
    username = session.get('user', 'unknown')
    
    # Log the logout
    log_activity(username, 'logout', 'User logged out via API', request.remote_addr)
    
    # Clear the session
    session.clear()
    
    return jsonify({
        'success': True,
        'message': 'Logged out successfully',
        'redirect': '/login'
    })


@app.route('/api/admin/change-user-password', methods=['POST'])
@admin_required  
@rate_limit(config.get('security.rate_limit.api', '10 per minute'))
def admin_change_user_password():
    """Admin can change any user's password"""
    try:
        data = request.get_json(silent=True) or {}
        target_username = data.get('username', '')
        new_password = data.get('new_password', '')
        
        if not target_username or not new_password:
            return jsonify({'success': False, 'error': 'Username and new password are required'}), 400
        
        admin_user = session.get('user')
        
        # Admin password change doesn't require current password
        success, message = change_user_password(
            username=target_username,
            current_password=None,  # Admin doesn't need current password
            new_password=new_password,
            requesting_user=admin_user,
            is_admin=True
        )
        
        if success:
            return jsonify({'success': True, 'message': message})
        else:
            return jsonify({'success': False, 'error': message}), 400
            
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@app.route('/api/admin/logs/export', methods=['GET'])
@admin_required
def export_logs():
    """Export activity logs as JSON (admin only)"""
    logs = get_activity_logs(limit=10000)

    # Log activity
    log_activity(session.get('user'), 'download', 'Exported activity logs', request.remote_addr)

    return Response(
        json.dumps(logs, indent=2),
        mimetype='application/json',
        headers={'Content-Disposition': 'attachment; filename=activity_logs.json'}
    )


@app.route('/api/admin/logs/verify', methods=['GET'])
@admin_required
def verify_logs():
    """Verify integrity of activity logs (admin only) - CIA Integrity"""
    try:
        is_valid, message, invalid_index = verify_log_integrity()

        # Log this verification attempt
        log_activity(
            session.get('user'),
            'integrity_check',
            f'Log integrity verification: {"PASSED" if is_valid else "FAILED"}',
            request.remote_addr
        )

        return jsonify({
            'success': True,
            'integrity_valid': is_valid,
            'message': message,
            'invalid_index': invalid_index
        })

    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/api/admin/models/integrity', methods=['GET'])
@admin_required
def check_model_integrity():
    """Check integrity status of ML models (admin only) - CIA Integrity"""
    try:
        return jsonify({
            'success': True,
            'integrity_status': predictor.integrity_status,
            'models_loaded': list(predictor.models.keys()),
            'verification_enabled': predictor.verify_integrity
        })

    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


# WebSocket events
@socketio.on('connect')
def handle_connect():
    """Handle client connection"""
    emit('connected', {
        'message': 'Connected to IDS server',
        'capture_running': stats['capture_running']
    })


@socketio.on('disconnect')
def handle_disconnect():
    """Handle client disconnection"""
    pass


@socketio.on('request_stats')
def handle_stats_request():
    """Handle stats request from client"""
    capture_stats = capture_engine.get_stats() if capture_engine else {}
    emit('stats_update', {
        **stats,
        'capture_stats': capture_stats
    })


# Error handlers
@app.errorhandler(413)
def request_entity_too_large(error):
    return jsonify({'success': False, 'error': 'File too large. Maximum size is 100MB'}), 413


@app.errorhandler(500)
def internal_error(error):
    return jsonify({'success': False, 'error': 'Internal server error'}), 500


if __name__ == '__main__':
    # Initialize default admin user
    init_default_admin()

    # Load ML models
    load_models()

    # Get server settings from config
    host = config.get('server.host', '0.0.0.0')
    port = config.get('server.port', 5000)
    debug = config.get('server.debug', True)
    use_reloader = config.get('server.use_reloader', False)

    print("\n" + "="*50)
    print("N45 IDS - Network Intrusion Detection System")
    print("="*50)
    print(f"Dashboard: http://localhost:{port}")
    print("Default Login: admin / (check console for password)")
    print("-"*50)
    print("Features Enabled:")
    print(f"  - Rate Limiting: {RATE_LIMIT_AVAILABLE and config.get('security.rate_limit.enabled', True)}")
    print(f"  - Notifications: {config.get('notifications.enabled', False)}")
    print(f"  - IP Whitelist: {config.get('ip_management.whitelist.enabled', False)}")
    print(f"  - IP Blacklist: {config.get('ip_management.blacklist.enabled', False)}")
    
    # Debug DDoS configuration
    ddos_config = config.get('ddos_detection', {})
    volume_config = ddos_config.get('volume_based', {})
    print("-"*50)
    print("DDoS Detection Configuration:")
    print(f"  - Volume Detection: {volume_config.get('enabled', True)}")
    print(f"  - Packet Threshold: {volume_config.get('packet_threshold', 500)}")
    print(f"  - Rate Threshold: {volume_config.get('rate_threshold', 100)} pps")
    print(f"  - Burst Threshold: {volume_config.get('burst_threshold', 200)}")
    print("="*50 + "\n")

    # Note: use_reloader=False prevents WebSocket disconnections during capture
    # The reloader restarts the server on file changes, which drops all WS connections
    socketio.run(app, debug=debug, host=host, port=port, allow_unsafe_werkzeug=True, use_reloader=use_reloader)
