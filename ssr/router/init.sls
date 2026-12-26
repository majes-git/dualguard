{#- Runs dualguard-server on a Session Smart Router, in the network namespace of
    a host interface. The conductor generates the settings, see conductor/plugin.py. -#}
{% set config = salt["pillar_data.get"]("dualguard") or {} %}
{% set role = config.get("role") %}
{% set server = config.get("server", {}) %}
{% set sync = config.get("sync-from") %}

{% set interface = "dualguard" %} {#- of the SSR, also the name of the namespace #}
{% set source = "salt://" ~ sls | replace(".", "/") %}
{% set binary = "/usr/local/sbin/dualguard-server" %}
{% set config_dir = "/etc/128technology/dualguard" %}
{% set state_dir = "/var/lib/128technology/dualguard" %}
{% set plugins = "/etc/128technology/plugins" %}
{% set default_scripts = plugins ~ "/network-scripts/default/kni_namespace" %}
{% set script_dir = plugins ~ "/network-scripts/host/" ~ interface %}
{% set state_script = "/usr/local/libexec/dualguard-state" %}
{% set exists = salt["file.file_exists"] %}

{% if role %}
{% set tls = exists(config_dir ~ "/tls.certificate") and exists(config_dir ~ "/tls.key") %}
{% set token = salt["file.read"](config_dir ~ "/sync.token").strip() if exists(config_dir ~ "/sync.token") else "" %}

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

dualguard binary:
  file.managed:
    - name: {{ binary }}
    - source: {{ source }}/dualguard-server
    - mode: "0755"

# This state comes with the SSR. Its image upgrades install these packages again.
dualguard network scripts:
  t128_pkg.installed:
    - name: t128-kni-namespace-scripts

# SSR 7 has the module in its kernel. Without it, the server uses wireguard-go.
dualguard kernel module:
  t128_pkg.installed:
    - name: kmod-wireguard
    - unless: modinfo wireguard

{% set problem = [] %}
{% if not tls and not server.get("WebURL") and (server.get("APIListen") or server.get("UIListen")) %}
{% do problem.append("The REST API and the management UI need a certificate in " ~ config_dir ~ "/tls.certificate and tls.key, or web-url.") %}
{% endif %}
{% if sync and not token and (role == "standby" or not exists(config_dir ~ "/server.conf")) %}
{% do problem.append("The token for the other router is missing in " ~ config_dir ~ "/sync.token.") %}
{% endif %}
{% if sync and role == "active" and not exists(config_dir ~ "/server.conf") %}
{% do problem.append("This router has no server.conf. It gets that as a standby router first. New keys would make all profiles useless. For a first setup, commit without sync-from.") %}
{% endif %}
{% if problem %}
dualguard settings:
  test.fail_without_changes:
    - name: {{ problem | join(" ") | json }}
    - failhard: True
    - require:
      - file: {{ config_dir }}
{% endif %}

# The REST API writes the users to server.conf, so Salt leaves that file alone.
# The settings in local.conf replace those in server.conf.
{{ config_dir }}/local.conf:
  file.managed:
    - mode: "0600"
    - show_changes: False
    - contents: |
        # Managed by the conductor.
        [Server]
        {%- if tls %}
        WebTLS = /etc/dualguard/tls.certificate /etc/dualguard/tls.key
        {%- endif %}
        {%- for name, value in server | dictsort %}
        {{ name }} = {{ value }}
        {%- endfor %}
        {%- if sync and token %}
        [Sync]
        From = {{ sync }}
        Token = {{ token }}
        {%- endif %}
    - require:
      - file: {{ config_dir }}

{% if not sync %}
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

# The SSR calls this when the interface has been down for ten seconds. That
# happens after the first commit, when the interface is older than these
# scripts, and all the time on a standby router.
{{ script_dir }}/reinit:
  file.managed:
    - mode: "0755"
    - makedirs: True
    - contents: |
        #!/bin/sh
        {%- if role == "active" %}
        {{ default_scripts }}/init "$@" || exit
        systemctl is-enabled --quiet dualguard-server || exit 0
        exec systemctl restart --no-block dualguard-server
        {%- else %}
        exit 0
        {%- endif %}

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

# For "show device-interface" and "show plugins state".
{{ state_script }}:
  file.managed:
    - source: {{ source }}/state.py
    - mode: "0755"
    - makedirs: True

{{ script_dir }}/state:
  file.symlink:
    - target: {{ state_script }}
    - makedirs: True

{{ plugins }}/state/128T-dualguard.yaml:
  file.managed:
    - makedirs: True
    - contents: |
        {%- for view in ["detail", "summary"] %}
        {{ view }}:
          csv:
            script:
              path: {{ state_script }}
              args:
                - --{{ view }}
        {%- endfor %}

/var/lib/128technology/kni/host/{{ interface }}.conf:
  file.managed:
    - makedirs: True
    - contents: |
        routing:
            - "default dev {kni_interface} via {kni_gateway}"

# Image upgrades of the SSR keep only what is listed somewhere. The conductor
# restores the rest.
/etc/ssr-upgrade/data-transfer.d/90-dualguard.yml:
  file.managed:
    - makedirs: True
    - contents: |
        version: "2.1"
        data:
          - dataset: DualGuard keys and users
            operations:
              - upgrade
              - archive
              - reinstall
            directories:
              - {{ config_dir }}/
              - {{ state_dir }}/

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
        # After a commit, the interface can appear later than this service. The
        # VPN over TLS uses the loopback interface.
        ExecStartPre=/bin/sh -c 'for i in $(seq 60); do ip netns exec {{ interface }} ip link show dev {{ interface }} >/dev/null 2>&1 && exec ip netns exec {{ interface }} ip link set lo up; sleep 1; done; echo "The interface {{ interface }} is missing."; exit 1'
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

# --no-block: the interface may need this run to finish first.
dualguard-server:
  service.enabled:
    - require:
      - cmd: dualguard daemon-reload
      - service: dualguard-server-sync.timer
      - file: {{ script_dir }}/monitoring

dualguard start:
  cmd.run:
    - name: systemctl start --no-block dualguard-server
    - unless: systemctl is-active dualguard-server | grep -qE '^(active|activating)'
    - require:
      - service: dualguard-server

dualguard restart: # sessions continue
  cmd.run:
    - name: systemctl restart --no-block dualguard-server
    - onlyif: systemctl is-enabled dualguard-server
    - require:
      - service: dualguard-server
    - onchanges:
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

{% elif exists("/etc/systemd/system/dualguard-server.service") %}
# The keys and users stay in {{ config_dir }} and {{ state_dir }}, also after an
# upgrade.
{% for unit in ["dualguard-server-sync.timer", "dualguard-server"] %}
{{ unit }}:
  service.dead:
    - enable: False
    - require_in:
      - file: {{ binary }}
{% endfor %}

{% for path in [
  binary,
  state_script,
  script_dir,
  plugins ~ "/state/128T-dualguard.yaml",
  "/var/lib/128technology/kni/host/" ~ interface ~ ".conf",
  "/etc/systemd/system/dualguard-server-sync.timer",
  "/etc/systemd/system/dualguard-server-sync.service",
  "/etc/systemd/system/dualguard-server.service",
] %}
{{ path }}:
  file.absent:
    - require:
      - service: dualguard-server-sync.timer
      - service: dualguard-server
{% endfor %}

dualguard daemon-reload:
  cmd.run:
    - name: systemctl daemon-reload
    - onchanges:
      - file: /etc/systemd/system/dualguard-server.service

{% else %}
dualguard is not configured:
  test.nop
{% endif %}
