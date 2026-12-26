# Example for /srv/pillar/dualguard.sls on the conductor.
dualguard:
  # active or standby
  role: active

  # Everything from the [Server] section of server.conf, see the README of
  # DualGuard. Only Endpoint is required. Changes restart the server. Users
  # must log in again only after changes of Port or of the first Address.
  server:
    Endpoint: vpn.example.com
    Issuer: Example
    Address: 10.0.0.1/24 # must match the tenant-prefixes of the SSR
    Routes: 0.0.0.0/0
    DNS: 10.1.1.53
    MTU: 1400
    WebURL: https://vpn.example.com
    Fallback: yes # VPN over TLS on TCP port 443, for clients in networks that block UDP
    APIListen: ":8444"
    #UIListen: ":8445" # management UI, then run "dualguard-server ui setup"

  # Certificate for passkeys and the REST API, for example a wildcard. New files
  # apply without a restart.
  tls:
    certificate: |
      -----BEGIN CERTIFICATE-----
      ...
      -----END CERTIFICATE-----
    key: |
      -----BEGIN PRIVATE KEY-----
      ...
      -----END PRIVATE KEY-----

  # Only with two routers: the REST API of the other one. Without this section,
  # Salt creates new keys on a router that has no server.conf.
  #sync:
  #  from: https://vpn2.example.com:8444
  #  token: ...
