# Panel app route (see hap_listener.tpl). The secret header tells the panel the
# request came through this edge, so the client address may be believed. It is
# set here, after every frontend rule (none of it is visible to the WAF), and
# only travels over TLS to a server whose certificate verifies for the name.
backend edge-panel-app
    mode http
    # No X-Forwarded-For from the defaults section (IPv4 frontend).
    option forwardfor except 0.0.0.0/0 if-none
    stick-table type ipv6 size 10k expire 5m store http_req_rate(60s)
    http-request del-header Cookie
    http-request del-header X-WHP- -m beg
    http-request del-header X-Forwarded- -m beg
    http-request del-header Forwarded
    http-request del-header X-Real-IP
    http-request del-header CF-Connecting-IP
    http-request set-header Host {{ panel_app.host }}
    http-request set-header X-WHP-Edge-Auth {{ panel_app.secret }}
    http-request set-header X-WHP-Edge-Client-IP %[var(txn.panel_client)]
    server panel {{ panel_app.upstream }} ssl verify required ca-file @system-ca sni str({{ panel_app.host }}) verifyhost {{ panel_app.host }}
