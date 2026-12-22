#!/usr/bin/env python3
"""Test exact benchmark runner client call"""

import subprocess
import os
import time

env = os.environ.copy()
env["OPENSSL_CONF"] = "/home/vijeth_b/pqc-tls-study/openssl/openssl_pqc.cnf"
env["LD_LIBRARY_PATH"] = "/usr/local/ssl-3.5.0/lib64"

# Start server
cmd = ["/usr/bin/openssl", "s_server",
    "-cert", "/home/vijeth_b/pqc-tls-study/certificates/server/classical/server.crt",
    "-key", "/home/vijeth_b/pqc-tls-study/certificates/server/classical/server.key",
    "-accept", "8443",
    "-tls1_3",
    "-groups", "X25519",
    "-www",
    "-quiet"]

print("Starting server...")
proc = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

time.sleep(2)

# Check socket
result = subprocess.run(['ss', '-tlnp'], capture_output=True, text=True)
print("Socket listening:", "8443" in result.stdout)

# EXACT benchmark runner client call
client_cmd = [
    "/usr/bin/openssl", "s_client",
    "-connect", "localhost:8443",
    "-CAfile", "/home/vijeth_b/pqc-tls-study/certificates/root/classical/ca.crt",
    "-groups", "X25519",
    "-tls1_3",
    "-quiet"
]

print("Running client...")
start_time = time.perf_counter()
try:
    client_result = subprocess.run(client_cmd, env=env, capture_output=True, text=True, 
                                 timeout=30, input="GET / HTTP/1.0\r\n\r\n")
    total_time = (time.perf_counter() - start_time) * 1000
    
    output = client_result.stdout + client_result.stderr
    success = (client_result.returncode == 0 and 
              ('CONNECTED' in output or 'HTTP/1.0 200 ok' in output or 'Content-type: text/html' in output))
    
    print("Client returncode:", client_result.returncode)
    print("Success:", success)
    print("Total time:", total_time)
    print("Output length:", len(output))
    print("Has CONNECTED:", 'CONNECTED' in output)
    print("Has HTTP/1.0 200 ok:", 'HTTP/1.0 200 ok' in output)
    print("Has Content-type: text/html:", 'Content-type: text/html' in output)
    print("Output preview:", output[:300])
    
except Exception as e:
    print("Error:", e)

# Kill server
proc.terminate()
try:
    proc.wait(timeout=5)
except subprocess.TimeoutExpired:
    proc.kill()