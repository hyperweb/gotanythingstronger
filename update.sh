#!/bin/bash
# Run on the droplet after uploading the new zip to /root:  bash /opt/gas/gotanythingstronger/update.sh
set -e
cd /opt/gas && unzip -o /root/gotanythingstronger-digitalocean.zip >/dev/null
cd /opt/gas/gotanythingstronger/server && npm install --omit=dev --silent
for kv in "REPLY_TO=carl@hyperweb.ca" "HOST_NAME=Carl" "ALERT_EMAILS=carl@hyperweb.ca"; do
  grep -q "^${kv%%=*}=" /etc/gas.env || echo "$kv" >> /etc/gas.env
done
systemctl restart gas
sleep 2
curl -s localhost:8080/api/health && echo "  <- updated and running"
