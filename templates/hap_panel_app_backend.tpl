# Panel app route (see hap_listener.tpl). The secret header tells the panel the
# request came through this edge, so the client address may be believed. It is
# set here, after every frontend rule (none of it is visible to the WAF), and
# only travels over TLS to a server whose certificate verifies for the name.
backend edge-panel-app
    mode http
    # No X-Forwarded-For from the defaults section (IPv4 frontend).
    option forwardfor except 0.0.0.0/0 if-none
    stick-table type ipv6 size 10k expire 5m store http_req_rate(60s),conn_cur
    # Waiting for one of the panel connections below is short, then 503.
    timeout queue 5s
    http-request del-header Cookie
    # Underscore spellings too: some servers read X_Real_IP as X-Real-IP.
    # X-WHP-Route-Probe (exactly that spelling) passes: the panel's turn-on
    # check, answered in the X-WHP-Route-Proof response header.
    http-request del-header ^(?!x-whp-route-probe$)x[-_]whp[-_] -m reg
    http-request del-header ^x[-_]forwarded[-_] -m reg
    http-request del-header Forwarded
    http-request del-header ^x[-_]real[-_]ip$ -m reg
    http-request del-header ^cf[-_]connecting[-_]ip$ -m reg
    http-request set-header Host {{ panel_app.host }}
    http-request set-header X-WHP-Edge-Auth {{ panel_app.secret }}
    http-request set-header X-WHP-Edge-Client-IP %[var(txn.panel_client)]
    server panel {{ panel_app.upstream }} ssl verify required ca-file @system-ca sni str({{ panel_app.host }}) verifyhost {{ panel_app.host }} maxconn {{ maxconn }} maxqueue {{ maxqueue }}

# Per-client count of large bodies in flight (hap_listener.tpl, sc0).
backend edge-panel-app-large
    stick-table type ipv6 size 10k expire 5m store conn_cur
