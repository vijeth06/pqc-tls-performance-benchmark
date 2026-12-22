#!/usr/bin/env python3
import sys
sys.path.insert(0, '/home/vijeth_b/pqc-tls-study/dashboard')
from app import app

if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000, debug=False)