from datetime import datetime
from auth import (
    hash_password, authenticate_user, load_users, save_users, 
    log_activity, sanitize_username
)


def change_user_password(username, current_password, new_password, requesting_user=None, is_admin=False, request_ip=None):
    """
    Change user password with security validation
    
    Args:
        username: Target username to change password for
        current_password: Current password (required for self-change)
        new_password: New password to set
        requesting_user: Username of who is making the request
        is_admin: Whether requesting user is admin (can change others' passwords)
        request_ip: IP address of the request for logging
    
    Returns:
        (success: bool, message: str)
    """
    try:
        # Input validation
        if not username or not new_password:
            return False, "Username and new password are required"
            
        # Sanitize username
        clean_username = sanitize_username(username)
        if not clean_username:
            return False, "Invalid username"
            
        # Validate new password strength
        password_valid, password_error = validate_password_strength(new_password)
        if not password_valid:
            return False, password_error
            
        users = load_users()
        
        if clean_username not in users:
            return False, "User not found"
            
        target_user = users[clean_username]
        
        # Authorization check
        if requesting_user == clean_username:
            # User changing their own password - verify current password
            if not current_password:
                return False, "Current password is required"
                
            # Verify current password
            current_user = authenticate_user(clean_username, current_password)
            if not current_user:
                # Log failed password verification
                log_activity(clean_username, 'password_change_failed', 
                           'Incorrect current password provided', request_ip)
                return False, "Current password is incorrect"
                
        elif is_admin and requesting_user != clean_username:
            # Admin changing another user's password - no current password needed
            log_activity(requesting_user, 'admin_password_change', 
                        f'Admin initiated password change for user: {clean_username}', request_ip)
            pass
            
        else:
            # Unauthorized password change attempt
            log_activity(requesting_user or 'unknown', 'password_change_unauthorized', 
                        f'Unauthorized password change attempt for user: {clean_username}', request_ip)
            return False, "Unauthorized: You can only change your own password"
        
        # Check if new password is same as current (additional security)
        try:
            if authenticate_user(clean_username, new_password):
                return False, "New password must be different from current password"
        except:
            # If authentication fails, it means passwords are different (good)
            pass
            
        # Generate new password hash
        new_salt, new_password_hash = hash_password(new_password)
        
        # Store previous password hash for history (optional security measure)
        if 'password_history' not in users[clean_username]:
            users[clean_username]['password_history'] = []
            
        # Keep last 3 password hashes to prevent reuse
        password_history = users[clean_username].get('password_history', [])
        current_hash = users[clean_username].get('password_hash', '')
        
        if current_hash:
            password_history.append({
                'hash': current_hash,
                'salt': users[clean_username].get('salt', ''),
                'changed_at': datetime.now().isoformat()
            })
            
        # Keep only last 3 passwords
        users[clean_username]['password_history'] = password_history[-3:]
        
        # Update user record
        users[clean_username]['salt'] = new_salt
        users[clean_username]['password_hash'] = new_password_hash
        users[clean_username]['password_changed_at'] = datetime.now().isoformat()
        users[clean_username]['password_changed_by'] = requesting_user or clean_username
        users[clean_username]['password_change_ip'] = request_ip or 'unknown'
        
        # Mark that password change is no longer required
        if users[clean_username].get('password_change_required'):
            users[clean_username]['password_change_required'] = False
            users[clean_username]['password_change_required_cleared'] = datetime.now().isoformat()
        
        # Save updated users
        save_users(users)
        
        # Log the activity with detailed information
        if requesting_user == clean_username:
            log_activity(requesting_user, 'password_changed', 
                        f'User successfully changed their own password', request_ip)
        else:
            log_activity(requesting_user, 'admin_password_changed', 
                        f'Admin successfully changed password for user: {clean_username}', request_ip)
            
        return True, "Password changed successfully"
        
    except Exception as e:
        # Log the error
        log_activity(requesting_user or 'unknown', 'password_change_error', 
                    f'Password change error for {username}: {str(e)}', request_ip)
        return False, f"Error changing password: {str(e)}"


def validate_password_strength(password):
    """
    Validate password meets security requirements
    
    Returns:
        (is_valid: bool, error_message: str)
    """
    if not password:
        return False, "Password is required"
        
    if len(password) < 8:
        return False, "Password must be at least 8 characters long"
        
    if len(password) > 128:
        return False, "Password must be less than 128 characters"
        
    # Check for at least one number
    if not any(c.isdigit() for c in password):
        return False, "Password must contain at least one number"
        
    # Check for at least one letter
    if not any(c.isalpha() for c in password):
        return False, "Password must contain at least one letter"
        
    # Check for at least one special character
    special_chars = "!@#$%^&*()_+-=[]{}|;:,.<>?"
    if not any(c in special_chars for c in password):
        return False, "Password must contain at least one special character (!@#$%^&*()_+-=[]{}|;:,.<>?)"
        
    # Check for common weak passwords
    weak_passwords = ['password', '12345678', 'qwerty123', 'admin123', 'password123']
    if password.lower() in weak_passwords:
        return False, "Password is too common. Please choose a stronger password"
        
    return True, "Password is strong"


def force_password_change_on_first_login(username):
    """
    Mark user as requiring password change on next login
    """
    try:
        users = load_users()
        if username in users:
            users[username]['force_password_change'] = True
            users[username]['password_change_required_at'] = datetime.now().isoformat()
            save_users(users)
            return True
    except Exception:
        pass
    return False


def check_password_change_required(username):
    """
    Check if user needs to change password
    
    Returns:
        bool: True if password change is required
    """
    try:
        users = load_users()
        if username in users:
            return users[username].get('force_password_change', False)
    except Exception:
        pass
    return False


def clear_password_change_requirement(username):
    """
    Clear the password change requirement after successful change
    """
    try:
        users = load_users()
        if username in users:
            users[username]['force_password_change'] = False
            if 'password_change_required_at' in users[username]:
                del users[username]['password_change_required_at']
            save_users(users)
            return True
    except Exception:
        pass
    return False