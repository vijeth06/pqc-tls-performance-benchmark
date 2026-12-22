#!/usr/bin/env python3
"""Debug benchmark runner single test exactly as it runs"""

import subprocess
import os
import time

env = os.environ.copy()
env["OPENSSL_CONF"] = "/home/vijeth_b/pqc-tls-study/openssl/openssl_pqc.cnf"
env["LD_LIBRARY_PATH"] = "/usr/local/ssl-3.5.0/lib64"

certs = {
    'server_cert': "/home/vijeth_b/pqc-tls-study/certificates/server/classical/server.crt",
    'server_key': "/home/vijeth_b/pqc-tls-study/certificates/server/classical/server.key",
}

crypto_config = {
    'tls': {'groups': 'X25519'}
}

port = 8443

# Start server
cmd = ["/usr/bin/openssl", "s_server",
    "-cert", certs["server_cert"],
    "-key", certs["server_key"],
    "-accept", str(port),
    "-tls1_3",
    "-groups", crypto_config['tls']['groups'],
    "-www",
    "-quiet"]

print("Starting server with cmd:", " ".join(cmd))
proc = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

# Wait for server to be ready - poll until socket appears
start_wait = time.time()
while time.time() - start_wait < 10:
    if proc.poll() is not None:
        stdout, stderr = proc.communicate()
        print("Server failed to start:")
        print("STDOUT:", stdout.decode()[:500])
        print("STDERR:", stderr.decode()[:500])
        exit(1)
    # Check if socket is listening
    result = subprocess.run(['ss', '-tlnp'], capture_output=True, text=True)
    if f':{port} ' in result.stdout:
        print(f"Server listening on port {port}")
        break
    time.sleep(0.2)
else:
    print("Server didn't start listening")
    exit(1)

# Run client
client_cmd = [
    "/usr/bin/openssl", "s_client",
    "-connect", f"localhost:{port}",
    "-CAfile", "/home/vijeth_b/pqc-tls-study/certificates/root/classical/ca.crt",
    "-groups", crypto_config['tls']['groups'],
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
    success = client_result.returncode == 0 and 'CONNECTED' in output
    
    print("Client returncode:", client_result.returncode)
    print("Success:", success)
    print("Total time:", total_time)
    print("Output:", output[:500])
    
    # Kill server
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
    print("Server stopped")
    
except Exception as e:
    print("Error:", e)
    proc.terminate()