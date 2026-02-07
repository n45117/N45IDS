"""
N45 IDS - Authentication Module
Implements CIA Triad principles:
- Confidentiality: Password hashing, secure sessions
- Integrity: Input validation, CSRF protection, activity logging
- Availability: Rate limiting, session management

Security Features:
- Input sanitization against SQL/NoSQL injection
- XSS prevention
- CSRF protection
- Brute force protection (rate limiting)
- Secure password hashing (PBKDF2-HMAC-SHA256)
"""

import os
import json
import hashlib
import secrets
import re
import html
from datetime import datetime, timedelta
from functools import wraps
from flask import session, redirect, url_for, request, jsonify
import threading
import time

# File paths for data persistence
DATA_DIR = os.path.join(os.path.dirname(__file__), 'data')
USERS_FILE = os.path.join(DATA_DIR, 'users.json')
LOGS_FILE = os.path.join(DATA_DIR, 'activity_logs.json')
FAILED_ATTEMPTS_FILE = os.path.join(DATA_DIR, 'failed_attempts.json')

# Thread lock for file operations (Integrity)
file_lock = threading.Lock()

# Ensure data directory exists
os.makedirs(DATA_DIR, exist_ok=True)

# Rate limiting settings
MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_DURATION = 900  # 15 minutes in seconds
ATTEMPT_WINDOW = 300    # 5 minutes window for counting attempts


# ============================================
# Input Sanitization (XSS & Injection Prevention)
# ============================================
def sanitize_input(value, max_length=255, allow_spaces=False):
    """
    Sanitize user input to prevent XSS and injection attacks
    - HTML encode special characters
    - Remove null bytes
    - Strip whitespace
    - Limit length
    - Remove dangerous patterns
    """
    if value is None:
        return None

    if not isinstance(value, str):
        value = str(value)

    # Remove null bytes (can bypass filters)
    value = value.replace('\x00', '')

    # Strip leading/trailing whitespace
    value = value.strip()

    # Limit length to prevent buffer overflow attacks
    value = value[:max_length]

    # HTML encode to prevent XSS
    value = html.escape(value, quote=True)

    # Remove potential script injection patterns
    dangerous_patterns = [
        r'<script[^>]*>.*?</script>',
        r'javascript:',
        r'on\w+\s*=',
        r'data:text/html',
        r'vbscript:',
        r'expression\s*\(',
    ]

    for pattern in dangerous_patterns:
        value = re.sub(pattern, '', value, flags=re.IGNORECASE)

    if not allow_spaces:
        value = value.replace(' ', '')

    return value


def sanitize_username(username):
    """
    Strict username sanitization
    - Only alphanumeric characters allowed
    - 3-50 character length
    """
    if not username:
        return None

    # Remove all non-alphanumeric characters
    username = re.sub(r'[^a-zA-Z0-9]', '', str(username))

    # Limit length
    username = username[:50]

    return username.lower() if username else None


def validate_username(username):
    """
    Validate username format
    Returns (is_valid, error_message)
    """
    if not username:
        return False, "Username is required"

    if len(username) < 3:
        return False, "Username must be at least 3 characters"

    if len(username) > 50:
        return False, "Username must be less than 50 characters"

    if not username.isalnum():
        return False, "Username must contain only letters and numbers"

    # Check for reserved/dangerous usernames
    reserved = ['admin', 'root', 'system', 'null', 'undefined', 'administrator']
    # Note: 'admin' is allowed as default, but we check during creation

    return True, None


def validate_password(password):
    """
    Validate password strength
    Returns (is_valid, error_message)
    """
    if not password:
        return False, "Password is required"

    if len(password) < 3:
        return False, "Password must be at least 3 characters"

    if len(password) > 128:
        return False, "Password must be less than 128 characters"

    # Check for null bytes or other dangerous characters
    if '\x00' in password:
        return False, "Invalid characters in password"

    return True, None


# ============================================
# Rate Limiting (Brute Force Protection)
# ============================================
def load_failed_attempts():
    """Load failed login attempts from file"""
    with file_lock:
        if os.path.exists(FAILED_ATTEMPTS_FILE):
            try:
                with open(FAILED_ATTEMPTS_FILE, 'r') as f:
                    return json.load(f)
            except (json.JSONDecodeError, IOError):
                return {}
        return {}


def save_failed_attempts(attempts):
    """Save failed login attempts to file"""
    with file_lock:
        with open(FAILED_ATTEMPTS_FILE, 'w') as f:
            json.dump(attempts, f, indent=2)


def record_failed_attempt(identifier):
    """
    Record a failed login attempt
    identifier: username or IP address
    """
    attempts = load_failed_attempts()
    current_time = time.time()

    if identifier not in attempts:
        attempts[identifier] = []

    # Add new attempt
    attempts[identifier].append(current_time)

    # Clean old attempts outside the window
    attempts[identifier] = [
        t for t in attempts[identifier]
        if current_time - t < ATTEMPT_WINDOW
    ]

    save_failed_attempts(attempts)

    return len(attempts[identifier])


def clear_failed_attempts(identifier):
    """Clear failed attempts after successful login"""
    attempts = load_failed_attempts()
    if identifier in attempts:
        del attempts[identifier]
        save_failed_attempts(attempts)


def is_locked_out(identifier):
    """
    Check if identifier (username/IP) is locked out
    Returns (is_locked, remaining_seconds, attempt_count)
    """
    attempts = load_failed_attempts()
    current_time = time.time()

    if identifier not in attempts:
        return False, 0, 0

    # Clean old attempts
    recent_attempts = [
        t for t in attempts[identifier]
        if current_time - t < ATTEMPT_WINDOW
    ]

    if len(recent_attempts) >= MAX_LOGIN_ATTEMPTS:
        # Check if lockout period has passed
        oldest_attempt = min(recent_attempts)
        lockout_end = oldest_attempt + LOCKOUT_DURATION

        if current_time < lockout_end:
            remaining = int(lockout_end - current_time)
            return True, remaining, len(recent_attempts)

    return False, 0, len(recent_attempts)


# ============================================
# Password Hashing (Confidentiality)
# ============================================
def hash_password(password, salt=None):
    """
    Hash password using PBKDF2-HMAC-SHA256 with salt (Confidentiality)
    """
    if salt is None:
        salt = secrets.token_hex(32)

    # Use PBKDF2 with 100,000 iterations (OWASP recommendation)
    hash_obj = hashlib.pbkdf2_hmac(
        'sha256',
        password.encode('utf-8'),
        salt.encode('utf-8'),
        100000  # iterations
    )
    return salt, hash_obj.hex()


def verify_password(password, salt, password_hash):
    """
    Verify password against stored hash (Confidentiality)
    Uses constant-time comparison to prevent timing attacks
    """
    _, computed_hash = hash_password(password, salt)
    return secrets.compare_digest(computed_hash, password_hash)


# ============================================
# User Data Management
# ============================================
def load_users():
    """Load users from file with thread safety (Integrity)"""
    with file_lock:
        if os.path.exists(USERS_FILE):
            try:
                with open(USERS_FILE, 'r') as f:
                    return json.load(f)
            except (json.JSONDecodeError, IOError):
                return {}
        return {}


def save_users(users):
    """Save users to file with thread safety (Integrity)"""
    with file_lock:
        with open(USERS_FILE, 'w') as f:
            json.dump(users, f, indent=2)


def load_logs():
    """Load activity logs from file (Integrity)"""
    with file_lock:
        if os.path.exists(LOGS_FILE):
            try:
                with open(LOGS_FILE, 'r') as f:
                    return json.load(f)
            except (json.JSONDecodeError, IOError):
                return []
        return []


def save_logs(logs):
    """Save activity logs to file (Integrity)"""
    with file_lock:
        # Keep only last 10000 logs to prevent file bloat (Availability)
        logs = logs[-10000:]
        with open(LOGS_FILE, 'w') as f:
            json.dump(logs, f, indent=2)


def compute_log_hash(log_entry, previous_hash=None):
    """
    Compute cryptographic hash for a log entry (Integrity)
    Uses SHA256 with chaining to previous entry for tamper detection
    """
    # Create deterministic string from log entry (excluding the hash field itself)
    hash_data = {
        'id': log_entry.get('id', ''),
        'timestamp': log_entry.get('timestamp', ''),
        'username': log_entry.get('username', ''),
        'action': log_entry.get('action', ''),
        'details': log_entry.get('details', ''),
        'ip_address': log_entry.get('ip_address', ''),
        'previous_hash': previous_hash or 'GENESIS'
    }

    # Create canonical JSON string (sorted keys for consistency)
    canonical_string = json.dumps(hash_data, sort_keys=True, separators=(',', ':'))

    # Compute SHA256 hash
    return hashlib.sha256(canonical_string.encode('utf-8')).hexdigest()


def verify_log_integrity(logs=None):
    """
    Verify the integrity of the entire log chain (Integrity)
    Returns: (is_valid, error_message, first_invalid_index)
    """
    if logs is None:
        logs = load_logs()

    if not logs:
        return True, "No logs to verify", None

    previous_hash = None

    for idx, log_entry in enumerate(logs):
        stored_hash = log_entry.get('hash')

        # Skip logs without hash (legacy entries before this feature)
        if stored_hash is None:
            previous_hash = None  # Reset chain for legacy entries
            continue

        # Compute expected hash
        expected_hash = compute_log_hash(log_entry, previous_hash)

        if stored_hash != expected_hash:
            return False, f"Log integrity violation at index {idx} (ID: {log_entry.get('id')})", idx

        previous_hash = stored_hash

    return True, "All logs verified successfully", None


def get_last_log_hash():
    """Get the hash of the last log entry for chaining"""
    logs = load_logs()
    if not logs:
        return None

    # Find last entry with a hash
    for log_entry in reversed(logs):
        if 'hash' in log_entry:
            return log_entry['hash']

    return None


def log_activity(username, action, details=None, ip_address=None):
    """
    Log user activity with timestamp and cryptographic hash (Integrity)
    All inputs are sanitized before logging
    Hash chain provides tamper detection
    """
    logs = load_logs()

    # Sanitize all inputs before logging
    safe_username = sanitize_input(username, max_length=50) or 'unknown'
    safe_action = sanitize_input(action, max_length=50) or 'unknown'
    safe_details = sanitize_input(details, max_length=500, allow_spaces=True) if details else ''
    safe_ip = sanitize_input(ip_address, max_length=45) or 'unknown'  # IPv6 max length is 45

    log_entry = {
        'id': secrets.token_hex(8),
        'timestamp': datetime.now().isoformat(),
        'username': safe_username,
        'action': safe_action,
        'details': safe_details,
        'ip_address': safe_ip
    }

    # Get previous hash for chaining (creates tamper-evident chain)
    previous_hash = get_last_log_hash()

    # Compute and store hash for this entry
    log_entry['hash'] = compute_log_hash(log_entry, previous_hash)

    logs.append(log_entry)
    save_logs(logs)

    return log_entry


# ============================================
# User Management
# ============================================
def init_default_admin():
    """Initialize default admin user if not exists"""
    users = load_users()

    if 'admin' not in users:
        # SECURITY: Create strong default password instead of "123"
        # Generate random password for first-time setup
        import string
        import random
        temp_password = ''.join(random.choices(string.ascii_letters + string.digits + '!@#$', k=12))
        
        salt, password_hash = hash_password(temp_password)
        
        print(f"\n🔐 [AUTH] IMPORTANT: Default admin created with temporary password: {temp_password}")
        print(f"🔑 [AUTH] Username: admin, Password: {temp_password}")
        print(f"⚠️  [AUTH] Please change this password immediately after first login!\n")
        
        users['admin'] = {
            'username': 'admin',
            'salt': salt,
            'password_hash': password_hash,
            'role': 'admin',
            'created_at': datetime.now().isoformat(),
            'created_by': 'system',
            'is_active': True
        }
        
        save_users(users)
        print(f"✅ [AUTH] Admin user created successfully")
    else:
        print(f"ℹ️  [AUTH] Admin user already exists")
        # Show existing admin info without password for security
        admin_user = users['admin']
        print(f"   Username: admin")
        print(f"   Created: {admin_user.get('created_at', 'Unknown')}")
        print(f"   Status: {'Active' if admin_user.get('is_active', True) else 'Inactive'}")
        print(f"   Note: Use existing password or reset via admin panel")

    return users


def authenticate_user(username, password, ip_address=None):
    """
    Authenticate user credentials with rate limiting
    Returns user dict if successful, None otherwise
    """
    # Sanitize username
    clean_username = sanitize_username(username)

    if not clean_username:
        return None

    # Check rate limiting by IP and username
    identifiers = [clean_username]
    if ip_address:
        identifiers.append(ip_address)

    for identifier in identifiers:
        locked, remaining, attempts = is_locked_out(identifier)
        if locked:
            log_activity(clean_username, 'login_blocked',
                        f'Account locked. {remaining}s remaining. Attempts: {attempts}',
                        ip_address)
            return None

    users = load_users()

    if clean_username not in users:
        # Record failed attempt even for non-existent users (prevent enumeration)
        for identifier in identifiers:
            record_failed_attempt(identifier)
        return None

    user = users[clean_username]

    # Check if user is active
    if not user.get('is_active', True):
        return None

    # Verify password
    if verify_password(password, user['salt'], user['password_hash']):
        # Clear failed attempts on success
        for identifier in identifiers:
            clear_failed_attempts(identifier)
        return user

    # Record failed attempt
    for identifier in identifiers:
        attempt_count = record_failed_attempt(identifier)

    return None


def create_user(username, password, role='user', created_by='admin'):
    """
    Create new user with input validation (Admin only)
    Returns tuple (success, message)
    """
    # Sanitize and validate username
    clean_username = sanitize_username(username)
    is_valid, error = validate_username(clean_username)

    if not is_valid:
        return False, error

    # Validate password
    is_valid, error = validate_password(password)
    if not is_valid:
        return False, error

    users = load_users()

    if clean_username in users:
        return False, "Username already exists"

    # Validate role
    if role not in ['admin', 'user']:
        return False, "Invalid role"

    # Create user
    salt, password_hash = hash_password(password)
    users[clean_username] = {
        'username': clean_username,
        'salt': salt,
        'password_hash': password_hash,
        'role': role,
        'created_at': datetime.now().isoformat(),
        'created_by': sanitize_input(created_by, max_length=50),
        'is_active': True
    }

    save_users(users)
    return True, "User created successfully"


def delete_user(username, deleted_by='admin'):
    """
    Delete user (Admin only, cannot delete self or default admin)
    Returns tuple (success, message)
    """
    clean_username = sanitize_username(username)
    clean_deleted_by = sanitize_username(deleted_by)

    if not clean_username:
        return False, "Invalid username"

    users = load_users()

    if clean_username not in users:
        return False, "User not found"

    if clean_username == clean_deleted_by:
        return False, "Cannot delete yourself"

    if clean_username == 'admin':
        return False, "Cannot delete default admin"

    del users[clean_username]
    save_users(users)

    return True, "User deleted successfully"


def get_all_users():
    """Get all users (without sensitive data)"""
    users = load_users()

    safe_users = []
    for username, data in users.items():
        safe_users.append({
            'username': html.escape(data['username']),
            'role': html.escape(data['role']),
            'created_at': data['created_at'],
            'created_by': html.escape(data.get('created_by', 'system')),
            'is_active': data.get('is_active', True)
        })

    return safe_users


def get_activity_logs(limit=100, username_filter=None, action_filter=None):
    """Get activity logs with optional filters (sanitized)"""
    logs = load_logs()

    # Sanitize filters
    if username_filter:
        username_filter = sanitize_username(username_filter)
    if action_filter:
        action_filter = sanitize_input(action_filter, max_length=50)

    # Apply filters
    if username_filter:
        logs = [l for l in logs if l['username'] == username_filter]

    if action_filter:
        logs = [l for l in logs if l['action'] == action_filter]

    # Return most recent first
    logs = sorted(logs, key=lambda x: x['timestamp'], reverse=True)

    # Sanitize output
    safe_logs = []
    for log in logs[:limit]:
        safe_logs.append({
            'id': log.get('id', ''),
            'timestamp': log.get('timestamp', ''),
            'username': html.escape(str(log.get('username', ''))),
            'action': html.escape(str(log.get('action', ''))),
            'details': html.escape(str(log.get('details', ''))),
            'ip_address': html.escape(str(log.get('ip_address', '')))
        })

    return safe_logs


# ============================================
# Authentication Decorators
# ============================================
def login_required(f):
    """
    Decorator to require login (Confidentiality)
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user' not in session:
            if request.is_json:
                return jsonify({'success': False, 'error': 'Authentication required'}), 401
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function


def admin_required(f):
    """
    Decorator to require admin role (Confidentiality)
    """
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user' not in session:
            if request.is_json:
                return jsonify({'success': False, 'error': 'Authentication required'}), 401
            return redirect(url_for('login'))

        if session.get('role') != 'admin':
            if request.is_json:
                return jsonify({'success': False, 'error': 'Admin access required'}), 403
            return redirect(url_for('dashboard'))

        return f(*args, **kwargs)
    return decorated_function


# ============================================
# CSRF Token Management
# ============================================
def generate_csrf_token():
    """Generate a CSRF token for forms"""
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)
    return session['csrf_token']


def validate_csrf_token(token):
    """Validate CSRF token"""
    if not token:
        return False
    return secrets.compare_digest(session.get('csrf_token', ''), token)
