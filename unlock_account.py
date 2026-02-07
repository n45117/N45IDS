"""
Account Unlock Utility
Unlocks locked accounts and clears failed login attempts
"""

import json
import os
import time
from datetime import datetime

# Paths
DATA_DIR = os.path.join(os.path.dirname(__file__), 'data')
FAILED_ATTEMPTS_FILE = os.path.join(DATA_DIR, 'failed_attempts.json')
USERS_FILE = os.path.join(DATA_DIR, 'users.json')

def load_failed_attempts():
    """Load failed attempts data"""
    try:
        if os.path.exists(FAILED_ATTEMPTS_FILE):
            with open(FAILED_ATTEMPTS_FILE, 'r') as f:
                return json.load(f)
    except Exception as e:
        print(f"Error loading failed attempts: {e}")
    return {}

def save_failed_attempts(attempts):
    """Save failed attempts data"""
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        with open(FAILED_ATTEMPTS_FILE, 'w') as f:
            json.dump(attempts, f, indent=2)
        return True
    except Exception as e:
        print(f"Error saving failed attempts: {e}")
        return False

def clear_lockouts():
    """Clear all lockouts"""
    print("🔓 ACCOUNT LOCKOUT MANAGEMENT")
    print("=" * 40)
    
    # Load current attempts
    attempts = load_failed_attempts()
    
    if not attempts:
        print("✅ No failed attempts recorded - no lockouts to clear")
        return
    
    print(f"📊 Current failed attempts data:")
    current_time = time.time()
    
    for identifier, attempt_times in attempts.items():
        recent_attempts = [t for t in attempt_times if current_time - t < 300]  # 5 min window
        
        if len(recent_attempts) >= 5:  # MAX_LOGIN_ATTEMPTS
            oldest_attempt = min(recent_attempts)
            lockout_end = oldest_attempt + 900  # LOCKOUT_DURATION
            
            if current_time < lockout_end:
                remaining = int(lockout_end - current_time)
                print(f"🔒 {identifier}: LOCKED ({len(recent_attempts)} attempts, {remaining}s remaining)")
            else:
                print(f"🔓 {identifier}: Lockout expired ({len(recent_attempts)} attempts)")
        else:
            print(f"✅ {identifier}: Not locked ({len(recent_attempts)} attempts)")
    
    # Ask for confirmation
    print(f"\n🔧 Options:")
    print(f"1. Clear all failed attempts (unlock all accounts)")
    print(f"2. Clear specific account")
    print(f"3. Show detailed information")
    print(f"4. Exit")
    
    choice = input("\nEnter choice (1-4): ").strip()
    
    if choice == "1":
        # Clear all attempts
        if save_failed_attempts({}):
            print("✅ All failed attempts cleared - all accounts unlocked!")
        else:
            print("❌ Failed to clear attempts")
    
    elif choice == "2":
        # Clear specific account
        username = input("Enter username or IP to unlock: ").strip()
        if username in attempts:
            del attempts[username]
            if save_failed_attempts(attempts):
                print(f"✅ Cleared failed attempts for: {username}")
            else:
                print(f"❌ Failed to clear attempts for: {username}")
        else:
            print(f"ℹ️  No failed attempts recorded for: {username}")
    
    elif choice == "3":
        # Show detailed info
        print(f"\n📋 DETAILED LOCKOUT INFORMATION:")
        print("=" * 50)
        
        for identifier, attempt_times in attempts.items():
            print(f"\n🔍 {identifier}:")
            print(f"   Total attempts: {len(attempt_times)}")
            
            for i, attempt_time in enumerate(sorted(attempt_times), 1):
                attempt_date = datetime.fromtimestamp(attempt_time)
                age = current_time - attempt_time
                print(f"   {i}. {attempt_date.strftime('%Y-%m-%d %H:%M:%S')} ({age:.0f}s ago)")
            
            recent_attempts = [t for t in attempt_times if current_time - t < 300]
            if len(recent_attempts) >= 5:
                oldest_recent = min(recent_attempts)
                lockout_end = oldest_recent + 300
                
                if current_time < lockout_end:
                    remaining = int(lockout_end - current_time)
                    print(f"   🔒 STATUS: LOCKED ({remaining} seconds remaining)")
                else:
                    print(f"   🔓 STATUS: Lockout expired")
            else:
                print(f"   ✅ STATUS: Not locked")
    
    else:
        print("👋 Exiting...")

def show_lockout_status():
    """Show current lockout status"""
    print("📊 CURRENT LOCKOUT STATUS")
    print("=" * 30)
    
    attempts = load_failed_attempts()
    current_time = time.time()
    
    if not attempts:
        print("✅ No accounts are locked out")
        return
    
    locked_accounts = []
    
    for identifier, attempt_times in attempts.items():
        recent_attempts = [t for t in attempt_times if current_time - t < 300]
        
        if len(recent_attempts) >= 5:
            oldest_attempt = min(recent_attempts)
            lockout_end = oldest_attempt + 300
            
            if current_time < lockout_end:
                remaining = int(lockout_end - current_time)
                locked_accounts.append((identifier, remaining))
    
    if locked_accounts:
        print(f"🔒 {len(locked_accounts)} account(s) currently locked:")
        for identifier, remaining in locked_accounts:
            print(f"   {identifier}: {remaining} seconds remaining")
    else:
        print("✅ No accounts currently locked out")

if __name__ == "__main__":
    try:
        print("🛠️  N45 IDS - Account Unlock Utility")
        print("=" * 40)
        
        # Show current status
        show_lockout_status()
        
        print()
        
        # Unlock interface
        clear_lockouts()
        
    except KeyboardInterrupt:
        print("\n\n👋 Interrupted by user")
    except Exception as e:
        print(f"\n❌ Error: {e}")
        import traceback
        traceback.print_exc()