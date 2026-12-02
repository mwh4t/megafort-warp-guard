# Megafort WARP guard

Health check and endpoint recovery for an existing, single-peer Cloudflare WARP WireGuard interface on Linux. The guard changes only the peer endpoint. Its TLS probes verify Cloudflare WARP egress and Google connectivity before it saves a replacement.

Requirements are Python 3.10+, curl with `if!DEVICE` support, WireGuard tools, and an already configured `wg-quick` interface. For split egress, use a separately provisioned WARP identity on each node and keep the interface's route policy explicit.

## Check

```sh
sudo python3 megafort-warp-guard.py --interface warp --status
python3 -m unittest -v
```

`--status` reports the current endpoint, verified traffic, and the region marker observable from the public Gemini page. A region marker is separate from tunnel health and is an approximation of Gemini availability. `--family 6` probes IPv6 payload traffic over a properly configured tunnel. The candidate WireGuard transport endpoints are IPv4.

## Install on a node using `wg-quick@warp`

```sh
sudo install -m 0755 megafort-warp-guard.py /usr/local/sbin/megafort-warp-guard
sudo install -m 0644 megafort-warp-guard.service megafort-warp-guard.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl start megafort-warp-guard.service
sudo systemctl enable --now megafort-warp-guard.timer
```

The default config is `/etc/wireguard/warp.conf`. For a different interface, update the systemd dependency and condition, then pass its name with `--interface`. Options `--config` and `--state-dir` accept explicit paths. Adapt the unit's writable paths and use a dedicated state directory for each instance.

The timer checks about every two minutes. Two failed probes and a successful direct control trigger a bounded search. If every candidate fails, the current endpoint is restored and searches pause briefly. WireGuard credentials stay in the existing local configuration.

For a tunnel that carries Gemini over IPv6, add the optional units and set the expected marker:

```sh
sudo install -m 0644 megafort-warp-geo@.service megafort-warp-geo@.timer /etc/systemd/system/
echo REGION=FIN | sudo tee /etc/default/megafort-warp-geo-warp-ai
sudo systemctl daemon-reload
sudo systemctl start megafort-warp-geo@warp-ai.service
sudo systemctl enable --now megafort-warp-geo@warp-ai.timer
```

This example assumes that `warp-ai` already has a working bound IPv6 route. For each candidate, the regional check requires WARP, Google HTTP 204 and the configured marker. Missing markers on the direct control stop the search, for example when Google changes its public page format. Review the unit logs if the search cannot find an acceptable exit. The application's routing policy determines whether clients can fall back to direct traffic.
