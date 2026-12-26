{#- Runs dualguard-server on a Session Smart Router, in the network namespace of
    a host interface. The settings come from the pillar, see pillar.example.sls. -#}
{% set config = salt["pillar.get"]("dualguard", {}) %}
{% set role = config.get("role", "active") %}
{% set server = config.get("server", {}) %}
{% set sync = config.get("sync", {}) %}
{% set tls = config.get("tls", {}) %}

{% set interface = "dualguard" %} {#- of the SSR, also the name of the namespace #}
{% set arch = {"x86_64": "amd64", "aarch64": "arm64"}[grains["cpuarch"]] %}
{% set binary = "/usr/local/sbin/dualguard-server" %}
{% set config_dir = "/etc/128technology/dualguard" %}
{% set state_dir = "/var/lib/128technology/dualguard" %}
{% set script_dir = "/etc/128technology/plugins/network-scripts/host/" ~ interface %}
{% set default_scripts = "/etc/128technology/plugins/network-scripts/default/kni_namespace" %}

{% if role not in ["active", "standby"] %}
{{ raise("dualguard: role must be active or standby") }}
{% elif role == "standby" and not sync %}
{{ raise("dualguard: a standby router needs sync") }}
{% endif %}

dualguard binary:
  file.managed:
    - name: {{ binary }}
    - source: salt://dualguard/dualguard-server-{{ arch }}
    - mode: "0755"

{% for path, target in [("/etc/dualguard", config_dir), ("/var/lib/dualguard-server", state_dir)] %}
{{ target }}:
  file.directory:
    - mode: "0700"
    - makedirs: True

{{ path }}:
  file.symlink:
    - target: {{ target }}
    - require:
      - file: {{ target }}
{% endfor %}

{% for name in ["certificate", "key"] if tls %}
{{ config_dir }}/tls.{{ name }}:
  file.managed:
    - contents_pillar: dualguard:tls:{{ name }}
    - mode: "0600"
    - show_changes: False
    - require:
      - file: {{ config_dir }}
    - require_in:
      - file: {{ config_dir }}/local.conf
{% endfor %}

# The REST API writes the users to server.conf, so Salt leaves that file alone.
# The settings in local.conf replace those in server.conf.
{{ config_dir }}/local.conf:
  file.managed:
    - mode: "0600"
    - show_changes: False
    - contents: |
        # Managed by Salt.
        [Server]
        {%- if tls %}
        {%- for name in ["WebTLS", "APITLS"] if name not in server %}
        {{ name }} = /etc/dualguard/tls.certificate /etc/dualguard/tls.key
        {%- endfor %}
        {%- endif %}
        {%- for name, value in server | dictsort %}
        {{ name }} = {{ {"True": "on", "False": "off"}.get(value | string, value) }} {#- YAML reads yes as true and off as false #}
        {%- endfor %}
        {%- if sync %}
        [Sync]
        From = {{ sync["from"] }}
        Token = {{ sync["token"] }}
        {%- endif %}
    - require:
      - file: {{ config_dir }}

{% if not sync %}
# A router with a partner gets server.conf from there. New keys would make all
# profiles useless.
dualguard server.conf:
  cmd.run:
    - name: {{ binary }} init --endpoint "$ENDPOINT"
    - env:
      - ENDPOINT: {{ server["Endpoint"] | json }}
    - creates: {{ config_dir }}/server.conf
    - require:
      - file: dualguard binary
      - file: /etc/dualguard
    - require_in:
      - service: dualguard-server
{% endif %}

{% for script in ["init", "startup", "shutdown"] %}
{{ script_dir }}/{{ script }}:
  file.symlink:
    - target: {{ default_scripts }}/{{ script }}
    - makedirs: True
{% endfor %}

# The SSR takes the interface down when this prints "down", so a standby router
# attracts no traffic.
{{ script_dir }}/monitoring:
  file.managed:
    - mode: "0755"
    - makedirs: True
    - contents: |
        #!/bin/sh
        # A restart of the server removes dualguard0 for a moment, so look again.
        for delay in 1 1 0; do
            if ip netns exec {{ interface }} ip link show dev dualguard0 >/dev/null 2>&1; then
                echo up
                exit
            fi
            sleep $delay
        done
        echo down

/var/lib/128technology/kni/host/{{ interface }}.conf:
  file.managed:
    - makedirs: True
    - contents: |
        routing:
            - "default dev {kni_interface} via {kni_gateway}"

# BindsTo and WantedBy: the namespace goes away with the SSR, so the server must
# stop and start together with it.
/etc/systemd/system/dualguard-server.service:
  file.managed:
    - contents: |
        [Unit]
        Description=DualGuard VPN server for Session Smart Router
        After=128T.service
        BindsTo=128T.service
        ConditionPathExists=/etc/dualguard/server.conf

        [Service]
        # No RuntimeDirectory: systemd would delete the sessions in it on every restart.
        # The VPN over TLS uses the loopback interface.
        ExecStartPre=/usr/sbin/ip netns exec {{ interface }} ip link set lo up
        ExecStart=/usr/sbin/ip netns exec {{ interface }} {{ binary }} run
        ExecReload={{ binary }} reload
        Restart=on-failure
        RestartSec=5

        [Install]
        WantedBy=multi-user.target 128T.service

# This runs outside of the namespace, because the SSR has its interface down on a
# standby router.
/etc/systemd/system/dualguard-server-sync.service:
  file.managed:
    - contents: |
        [Unit]
        Description=Copy users and configuration to this DualGuard standby server
        After=network-online.target
        Wants=network-online.target

        [Service]
        Type=oneshot
        ExecStart={{ binary }} sync

/etc/systemd/system/dualguard-server-sync.timer:
  file.managed:
    - contents: |
        [Unit]
        Description=Keep this DualGuard standby server up to date

        [Timer]
        OnActiveSec=1s
        OnUnitInactiveSec=1min
        AccuracySec=5s

        [Install]
        WantedBy=timers.target

dualguard daemon-reload:
  cmd.run:
    - name: systemctl daemon-reload
    - onchanges:
      - file: /etc/systemd/system/dualguard-server.service
      - file: /etc/systemd/system/dualguard-server-sync.service
      - file: /etc/systemd/system/dualguard-server-sync.timer

{% if role == "active" %}
dualguard-server-sync.timer:
  service.dead:
    - enable: False
    - require:
      - cmd: dualguard daemon-reload

dualguard-server:
  service.running:
    - enable: True
    - require:
      - cmd: dualguard daemon-reload
      - service: dualguard-server-sync.timer
      - file: {{ script_dir }}/monitoring
    - watch: # sessions continue after a restart
      - file: dualguard binary
      - file: {{ config_dir }}/local.conf
      - file: /etc/systemd/system/dualguard-server.service
{% else %}
dualguard-server:
  service.dead:
    - enable: False
    - require:
      - cmd: dualguard daemon-reload

# The users log in to the other router now. These old sessions must not come back.
/run/dualguard-server/sessions.json:
  file.absent:
    - require:
      - service: dualguard-server

dualguard-server-sync.timer:
  service.running:
    - enable: True
    - require:
      - service: dualguard-server
      - file: dualguard binary
      - file: {{ config_dir }}/local.conf
{% endif %}
