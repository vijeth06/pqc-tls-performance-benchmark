#!/bin/bash
# Set up passwordless sudo for tc command
echo "vijeth_b ALL=(ALL) NOPASSWD: /usr/sbin/tc" | sudo tee /etc/sudoers.d/tc-netem
sudo chmod 440 /etc/sudoers.d/tc-netem
echo "Done. Testing..."
sudo -n tc qdisc show dev eth0