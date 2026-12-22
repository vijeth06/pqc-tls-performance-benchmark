import sys
sys.path.insert(0, '/home/vijeth_b/pqc-tls-study/dashboard')
from app import app

with app.test_client() as client:
    response = client.get('/api/state')
    print(response.get_json())