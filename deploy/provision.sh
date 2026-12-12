#!/usr/bin/env bash
# Olympus Incident Responder | VM provisioning (Ubuntu 24.04)
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y python3 python3-venv python3-pip curl ufw
curl -sL https://aka.ms/InstallAzureCLIDeb | bash
id oir >/dev/null 2>&1 || useradd -m -s /bin/bash oir
python3 -m venv /opt/oir-venv
/opt/oir-venv/bin/pip install --upgrade pip
/opt/oir-venv/bin/pip install "/opt/olympus-ripper[ir,azure]"
install -d -o oir -m 0700 /var/lib/olympus-ir/cases
cat >/etc/systemd/system/olympus-ir.service <<'UNIT'
[Unit]
Description=Olympus Incident Responder
After=network-online.target
[Service]
User=oir
Environment=OIR_CASES=/var/lib/olympus-ir/cases
Environment=OIR_HOST=0.0.0.0
Environment=OIR_PORT=8484
ExecStart=/opt/oir-venv/bin/oir
Restart=on-failure
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/olympus-ir /home/oir
PrivateTmp=true
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now olympus-ir
# Inbound: SSH and the forwarded app port only
ufw default deny incoming
ufw allow 22/tcp
ufw allow 8484/tcp
ufw --force enable
echo "Olympus IR running. Open http://127.0.0.1:8484 on the host."
