#!/usr/bin/env python3
"""
QUICK CAPTURE STARTER
====================
Automatically starts packet capture on N45 IDS
"""

import requests
import json
import time

def start_capture():
    """Start packet capture via API"""
    base_url = "http://127.0.0.1:5000"
    
    print("🚀 STARTING N45 IDS PACKET CAPTURE")
    print("=" * 40)
    
    # 1. Get available interfaces
    print("1. Getting available interfaces...")
    try:
        response = requests.get(f"{base_url}/api/interfaces", timeout=5)
        if response.status_code == 200:
            interfaces = response.json()
            print(f"   ✅ Found {interfaces.get('count', 0)} interfaces")
            
            # Find recommended interface
            recommended = None
            for iface in interfaces.get('interfaces', []):
                if iface.get('recommended', False) or iface.get('status') == 'connected':
                    recommended = iface
                    break
            
            if not recommended and interfaces.get('interfaces'):
                recommended = interfaces['interfaces'][0]  # Use first available
            
            if recommended:
                interface_name = recommended.get('name', '')
                print(f"   📡 Using interface: {recommended.get('display_name', interface_name)}")
                print(f"      Status: {recommended.get('status', 'unknown')}")
                print(f"      IP: {recommended.get('address', 'unknown')}")
            else:
                print("   ⚠️  No interfaces found, using default")
                interface_name = None
                
        else:
            print(f"   ❌ Failed to get interfaces: {response.status_code}")
            interface_name = None
            
    except Exception as e:
        print(f"   ❌ Error getting interfaces: {e}")
        interface_name = None
    
    # 2. Start capture
    print("2. Starting packet capture...")
    try:
        payload = {
            'interface': interface_name
        }
        
        response = requests.post(f"{base_url}/api/capture/start", 
                               json=payload, timeout=10)
        
        if response.status_code == 200:
            result = response.json()
            if result.get('success'):
                print(f"   ✅ Capture started successfully!")
                print(f"      Interface: {result.get('interface', 'default')}")
                return True
            else:
                print(f"   ❌ Capture failed: {result.get('error', 'Unknown error')}")
                return False
        else:
            print(f"   ❌ API error: {response.status_code}")
            print(f"      Response: {response.text[:200]}")
            return False
            
    except Exception as e:
        print(f"   ❌ Error starting capture: {e}")
        return False
    
    # 3. Verify capture started
    print("3. Verifying capture status...")
    time.sleep(2)
    
    try:
        response = requests.get(f"{base_url}/api/stats", timeout=5)
        if response.status_code == 200:
            stats = response.json()
            capture_running = stats.get('capture_running', False)
            
            if capture_running:
                print(f"   ✅ Capture verified as RUNNING")
                print(f"      Models loaded: {stats.get('models_loaded', 0)}")
                return True
            else:
                print(f"   ❌ Capture still shows as stopped")
                return False
        else:
            print(f"   ⚠️  Could not verify status: {response.status_code}")
            return False
            
    except Exception as e:
        print(f"   ❌ Error verifying status: {e}")
        return False

def main():
    print("🎯 N45 IDS AUTOMATIC CAPTURE STARTER")
    print("=" * 50)
    
    if start_capture():
        print("\n✅ SUCCESS! Packet capture is now running")
        print("\n📊 You can now monitor with:")
        print("   python debug_monitor.py")
        print("   python monitor_capture_performance.py")
        print("\n🚀 Ready for DoS attack testing!")
    else:
        print("\n❌ Failed to start capture")
        print("\n🔧 Try manual start:")
        print("   1. Open http://127.0.0.1:5000")
        print("   2. Login with admin credentials")
        print("   3. Click 'Start Capture' button")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n👋 Cancelled")