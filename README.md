# ApFree WiFiDog (`wifidogx`) — High-Performance OpenWrt Captive Portal Daemon

- Set `JsFilter 1` (default) to shed non-browser HTTP background requests via JS redirect, or `JsFilter 0` (HTTP 302) if clients require non-JS in-app auth webviews.
- HTTPS portal interception serves local `apfree.crt` and triggers browser PKI warnings on unmanaged clients by design; rely on HTTP/CNA 302 probes (`captive_seed_domains`) as the primary portal trigger.
- Enable `PortalTicketRequired 1` only after the cloud auth server echoes `portal_ticket` across all upgraded gateways.
- Never bring down the active WAN interface (`eth1`/`wan`) in automated remote router tests, as losing default route severs the session; run WAN-unplug checks manually.
