#!/usr/bin/env python3
"""Apply network profile to loopback interface"""

import subprocess

def apply_network_profile(profile_name: str) -> bool:
    """Apply network impairment profile to loopback interface."""
    profiles = {
        'clean_lan': {'delay_ms': 0, 'loss_percent': 0},
        'normal_4g_wifi': {'delay_ms': 50, 'loss_percent': 1},
        'congested_mobile': {'delay_ms': 100, 'loss_percent': 3},
    }
    
    profile = profiles.get(profile_name)
    if not profile:
        print(f"Unknown profile: {profile_name}")
        return False
    
    # First restore
    subprocess.run(["sudo", "tc", "qdisc", "del", "dev", "lo", "root"], 
                   capture_output=True, timeout=10)
    
    if profile['delay_ms'] == 0 and profile['loss_percent'] == 0:
        print(f"  Network: Clean LAN (no impairment)")
        return True
    
    # Build tc command for loopback
    cmd = ["sudo", "tc", "qdisc", "add", "dev", "lo", "root", "netem"]
    
    if profile['delay_ms'] > 0:
        cmd.extend(["delay", f"{profile['delay_ms']}ms"])
    
    if profile['loss_percent'] > 0:
        cmd.extend(["loss", "random", f"{profile['loss_percent']}%"])
    
    cmd.extend(["limit", "1000"])
    
    try:
        print(f"  Applying netem to loopback: {' '.join(cmd)}")
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if result.returncode != 0:
            print(f"  Warning: netem apply failed: {result.stderr}")
            # Try cleanup first
            subprocess.run(["sudo", "tc", "qdisc", "del", "dev", "lo", "root"], capture_output=True)
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            if result.returncode != 0:
                print(f"  Error: netem apply failed: {result.stderr}")
                return False
        print(f"  Network profile applied: delay={profile.get('delay_ms', 0)}ms, loss={profile.get('loss_percent', 0)}%")
        return True
    except Exception as e:
        print(f"  Error applying network profile: {e}")
        return False

def restore_network():
    """Restore network to default state."""
    try:
        subprocess.run(["sudo", "tc", "qdisc", "del", "dev", "lo", "root"], 
                       capture_output=True, timeout=10)
    except Exception:
        pass

# Test
if __name__ == "__main__":
    import sys
    profile = sys.argv[1] if len(sys.argv) > 1 else "clean_lan"
    apply_network_profile(profile)
    subprocess.run(["tc", "qdisc", "show", "dev", "lo"])