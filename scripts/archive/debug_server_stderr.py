#!/usr/bin/env python3
"""Debug server process in benchmark context"""

import subprocess
import os
import time
import yaml

env = os.environ.copy()
env["OPENSSL_CONF"] = "/home/vijeth_b/pqc-tls-study/openssl/openssl_pqc.cnf"
env["LD_LIBRARY_PATH"] = "/usr/local/ssl-3.5.0/lib64"

certs = {
    'server_cert': "/home/vijeth_b/pqc-tls-study/certificates/server/classical/server.crt",
    'server_key': "/home/vijeth_b/pqc-tls-study/certificates/server/classical/server.key",
}

cmd = ["/usr/bin/openssl", "s_server",
    "-cert", certs["server_cert"],
    "-key", certs["server_key"],
    "-accept", "8443",
    "-tls1_3",
    "-groups", "X25519",
    "-www",
    "-quiet"]

print("Starting server...")
proc = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

time.sleep(2)
print("Server poll:", proc.poll())

# Check socket
result = subprocess.run(['ss', '-tlnp'], capture_output=True, text=True)
print("Socket:", "8443" in result.stdout)
print("Socket details:", result.stdout)

# Try to read stderr non-blocking
import fcntl
import sys

# Make stderr non-blocking
fd = proc.stderr.fileno()
fl = fcntl.fcntl(fd, fcntl.F_GETFL)
fcntl.fcntl(fd, fcntl.F_SETFL, fl | os.O_NONBLOCK)

try:
    stderr_data = proc.stderr.read()
    if stderr_data:
        print("Server stderr:", stderr_data.decode()[:500])
except:
    pass

# Run client
client_cmd = ["/usr/bin/openssl", "s_client",
    "-connect", "localhost:8443",
    "-CAfile", "/home/vijeth_b/pqc-tls-study/certificates/root/classical/ca.crt",
    "-groups", "X25519",
    "-tls1_3",
    "-quiet"]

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
    print("Has HTTP/1.0 200 ok:", 'HTTP/1.0 200 ok' in output)
    print("Output preview:", output[:300])
    
except subprocess.TimeoutExpired as e:
    print("CLIENT TIMEOUT!")
    print("Client stderr:", e.stderr[:200] if e.stderr else "None")
except Exception as e:
    print("Error:", e)

# Read server stderr after client
time.sleep(1)
try:
    stderr_data = proc.stderr.read()
    if stderr_data:
        print("Server stderr after client:", stderr_data.decode()[:1000])
except:
    pass

# Kill server
proc.terminate()
try:
    proc.wait(timeout=5)
except subprocess.TimeoutExpired:
    proc.kill()