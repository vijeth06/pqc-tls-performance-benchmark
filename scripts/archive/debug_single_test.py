#!/usr/bin/env python3
import subprocess
import os
import time

env = os.environ.copy()
env["OPENSSL_CONF"] = "/home/vijeth_b/pqc-tls-study/openssl/openssl_pqc.cnf"
env["LD_LIBRARY_PATH"] = "/usr/local/ssl-3.5.0/lib64"

certs = {
    "server_cert": "/home/vijeth_b/pqc-tls-study/certificates/server/classical/server.crt",
    "server_key": "/home/vijeth_b/pqc-tls-study/certificates/server/classical/server.key",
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
import subprocess as sp
result = sp.run(["ss", "-tlnp"], capture_output=True, text=True)
print("Socket:", "8443" in result.stdout)

# Run client
client_cmd = ["/usr/bin/openssl", "s_client",
    "-connect", "localhost:8443",
    "-CAfile", "/home/vijeth_b/pqc-tls-study/certificates/root/classical/ca.crt",
    "-groups", "X25519",
    "-tls1_3",
    "-quiet"]

client = subprocess.run(client_cmd, env=env, capture_output=True, text=True, timeout=30, input="GET / HTTP/1.0\r\n\r\n")
print("Client returncode:", client.returncode)
print("Client stdout:", client.stdout[:200])
print("Client stderr:", client.stderr[:200])

# Wait for server
try:
    proc.wait(timeout=10)
    print("Server exit code:", proc.returncode)
    stdout, stderr = proc.communicate()
    print("Server stdout:", stdout.decode()[:500])
    print("Server stderr:", stderr.decode()[:500])
except Exception as e:
    print("Server wait error:", e)