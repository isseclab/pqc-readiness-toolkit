#!/bin/sh
# PQC Workbench start-up: render the nginx config from its templates, then initialise data and database.
set -e
HOME_DIR=${PQC_HOME:-/opt/pqc-workbench}
DATA=${PQC_DATA:-/data}
TOOLS=${PQC_TOOLS:-/opt/pqc}
PORT=${PQC_HTTPS_PORT:-443}
LISTEN6=""
[ "${PQC_LISTEN_IPV6:-0}" = "1" ] && LISTEN6="listen [::]:${PORT} ssl;"
for f in pqc-workbench.conf pqc-fastcgi.conf; do
  sed -e "s#{{LISTEN}}#${PORT}#g" -e "s#{{LISTEN6}}#${LISTEN6}#g" -e "s#{{PORT}}#${PORT}#g" \
      -e "s#{{DATA}}#${DATA}#g" -e "s#{{HOME}}#${HOME_DIR}#g" -e "s#{{TOOLS}}#${TOOLS}#g" \
      -e "s#{{SESSION_HOURS}}#${PQC_SESSION_HOURS:-8}#g" \
      "/etc/nginx/${f}.template" > "/etc/nginx/${f}"
done
python3 "${HOME_DIR}/runner/init.py"
nginx -t -c /etc/nginx/pqc-workbench.conf 2>&1 | grep -v "syntax is ok" || true
