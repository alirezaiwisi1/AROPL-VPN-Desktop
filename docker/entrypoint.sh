#!/bin/sh
# Starts the core. The data folder is the volume /var/lib/arman-vpn.
# The first start gives the panel and the proxy their logins and opens
# both to the container's network (arman-vpn-core -setup-server
# -expose-panel: the published port decides who reaches them), then prints
# the logins.
set -eu

data=/var/lib/arman-vpn
mkdir -p "$data"
if [ ! -f "$data/config.json" ]; then
  arman-vpn-core -data-dir "$data" -setup-server=- -expose-panel
fi
exec arman-vpn-core -plain -data-dir "$data"
