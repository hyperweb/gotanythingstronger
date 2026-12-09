#!/bin/bash
# Run on the droplet to pull the latest code from GitHub and restart:  bash /opt/gas/gotanythingstronger/deploy.sh
set -e
cd /opt/gas/gotanythingstronger
git pull --ff-only
cd server && npm install --omit=dev --silent
systemctl restart gas
sleep 2
curl -s localhost:8080/api/health && echo "  <- updated and running"
