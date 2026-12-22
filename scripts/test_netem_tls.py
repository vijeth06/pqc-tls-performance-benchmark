#!/usr/bin/env python3
"""Test TLS handshake with netem applied"""

import subprocess
import os
import time

env = os.environ.copy()
env["OPENSSL_CONF"] = "/home/vijeth_b/pqc-tls-study/openssl/openssl_pqc.cnf"
env["LD_LIBRARY_PATH"] = "/usr/local/ssl-3.5.0/lib64"

# Apply netem for 4G/WiFi profile
print("Applying netem (50ms delay, 1% loss)...")
result = subprocess.run([
    "sudo", "tc", "qdisc", "add", "dev", "eth0", "root", "netem", 
    "delay", "50ms", "loss", "1%", "limit", "1000"
], capture_output=True, text=True)
print(f"Netem apply: {result.returncode}")
if result.returncode != 0:
    print(f"Error: {result.stderr}")
    # Try cleanup first
    subprocess.run(["sudo", "tc", "qdisc", "del", "dev", "eth0", "root"], capture_output=True)
    result = subprocess.run([
        "sudo", "tc", "qdisc", "add", "dev", "eth0", "root", "netem", 
        "delay", "50ms", "loss", "1%", "limit", "1000"
    ], capture_output=True, text=True)
    print(f"Retry: {result.returncode}")

print("Netem applied:")
subprocess.run(["tc", "qdisc", "show", "dev", "eth0"])

# Kill any existing servers
subprocess.run(["pkill", "-f", "openssl.*s_server"], capture_output=True)
time.sleep(0.5)

# Start server
certs = {
    'server_cert': "/home/vijeth_b/pqc-tls-study/certificates/server/classical/server.crt",
    'server_key': "/home/vijeth_b/pqc-tls-study/certificates/server/classical/server.key",
    'ca_cert': "/home/vijeth_b/pqc-tls-study/certificates/root/classical/ca.crt",
}

server_cmd = [
    "/usr/bin/openssl", "s_server",
    "-cert", certs["server_cert"],
    "-key", certs["server_key"],
    "-accept", "8443",
    "-tls1_3",
    "-groups", "X25519",
    "-www", "-quiet"
]

print("Starting server...")
server_proc = subprocess.Popen(server_cmd, env=env, 
                               stdout=subprocess.DEVNULL, 
                               stderr=subprocess.DEVNULL)

# Wait for server
start_wait = time.time()
while time.time() - start_wait < 10:
    if server_proc.poll() is not None:
        print("Server failed to start")
        exit(1)
    result = subprocess.run(["ss", "-tlnp"], capture_output=True, text=True)
    if ":8443 " in result.stdout:
        print("Server listening on port 8443")
        break
    time.sleep(0.2)

# Run client
client_cmd = [
    "/usr/bin/openssl", "s_client",
    "-connect", "localhost:8443",
    "-CAfile", certs["ca_cert"],
    "-groups", "X25519",
    "-tls1_3", "-quiet"
]

print("Running client with netem...")
start_time = time.perf_counter()
try:
    client_result = subprocess.run(client_cmd, env=env, capture_output=True, text=True, 
                                 timeout=30, input="GET / HTTP/1.0\r\n\r\n")
    total_time = (time.perf_counter() - start_time) * 1000
    
    output = client_result.stdout + client_result.stderr
    success = (client_result.returncode == 0 and 
              ("CONNECTED" in output or "HTTP/1.0 200 ok" in output or "Content-type: text/html" in output))
    
    print(f"Client returncode: {client_result.returncode}")
    print(f"Success: {success}")
    print(f"Total time: {total_time:.2f} ms")
    print(f"Output length: {len(output)}")
    
    # Check for delay evidence
    if total_time > 50:
        print("✓ Netem delay detected!")
    else:
        print("✗ No significant delay detected")
    
except Exception as e:
    print(f"Error: {e}")

# Kill server
server_proc.terminate()
try:
    server_proc.wait(timeout=3)
except subprocess.TimeoutExpired:
    server_proc.kill()

# Cleanup netem
subprocess.run(["sudo", "tc", "qdisc", "del", "dev", "eth0", "root"], capture_output=True)
print("Netem cleaned up")