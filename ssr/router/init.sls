{#- Runs dualguard-server on a Session Smart Router, in the network namespace of
    a host interface. The conductor generates the settings, see conductor/plugin.py. -#}
{#- The conductor writes the data of every router on a commit. Until then the file
    is missing. That is no request to remove a server, so nothing changes. #}
{% set data = "salt://data/dualguard/" ~ opts["id"] ~ ".sls" %}
{% set committed = salt["cp.hash_file"](data, saltenv="plugins") %}
{% set config = salt["pillar_data.get"]("dualguard") or {} if committed else {} %}
{% set server = config.get("server") %}
{% set tls = config.get("tls") %}
{% set pair = config.get("pair") %} {#- this node and the other one #}

{% set interface = "dg" %} {#- of the SSR #}
{#- Before 1.4.5 it was "dg". It stays so until the first commit after the update. #}
{% set old_namespace = "dg" %}
{% set namespace = config.get("namespace", old_namespace) %}
{% set source = "salt://" ~ sls | replace(".", "/") %}
{% set binary = "/usr/local/sbin/dualguard-server" %}
{% set config_dir = "/etc/128technology/dualguard" %}
{% set state_dir = "/var/lib/128technology/dualguard" %}
{% set plugins = "/etc/128technology/plugins" %}
{% set default_scripts = plugins ~ "/network-scripts/default/kni_namespace" %}
{% set script_dir = plugins ~ "/network-scripts/host/" ~ interface %}
{% set state_script = "/usr/local/libexec/dualguard-state" %}
{% set script = "/usr/local/libexec/dualguard-interface" %}
{% set command_dir = "/usr/local/libexec/dualguard" %}
{% set command_file = plugins ~ "/command/128T-dualguard.yaml" %}
{% set gateway = "/run/dualguard-gateway" %} {#- of the interface #}
{% set loaded = "/run/dualguard-server.loaded" %} {#- checksums of what the running server started with #}
{% set exists = salt["file.file_exists"] %}
{% set conductor = exists("/usr/libexec/128T-dualguard/plugin.py") %}
{% set peer_port = 8446 %}

{% if server %}
{% set problem = [] %}
{#- Files that somebody has put in the default place win over the certificate of
    the conductor. #}
{% set certificate = config.get("certificate") %}
{% if certificate and exists(tls[0]) and exists(tls[1]) %}
{% set certificate = None %}
{% elif certificate %}
{% set tls = [config_dir ~ "/conductor.certificate", config_dir ~ "/conductor.key"] %}
{% do server.update({"WebTLS": tls | join(" ")}) %}
{% if certificate.get("error") %}
{% do problem.append("The conductor could not make the certificate for the REST API: " ~ certificate.get("error")) %}
{% elif not certificate.get("key") %}
{% do problem.append("The conductor did not know the Salt key of this node when it made the certificate for the REST API. Once the node is connected, change something in the configuration and commit again.") %}
{% endif %}
{% endif %}
{% for path in tls if not certificate and not exists(path) %}
{% do problem.append("The file " ~ path ~ " is missing. The server needs a certificate and its key" ~ (", the same on both nodes." if pair else ".")) %}
{% endfor %}
{% if problem and not certificate and server.get("WebURL") %}
{% do problem.append("Because passkey is on, the conductor makes no certificate: browsers accept passkeys only with a certificate that they trust. Put your own on the router, or turn passkey off and commit.") %}
{% elif problem and not certificate and tls == [config_dir ~ "/tls.certificate", config_dir ~ "/tls.key"] %}
{% do problem.append("The conductor can make them: change something in the configuration and commit again.") %}
{% endif %}

{# The SSR knows the addresses in its configuration, or it was installed with them. #}
{% set addresses = [] %}
{% if pair %}
{% set init = "/etc/128technology/global.init" %}
{% set nodes = (salt["file.read"](init) | load_json).get("init", {}).get("control", {}) if exists(init) else {} %}
{% for node in pair %}
{% do addresses.append(node["address"] or nodes.get(node["node"], {}).get("host")) %}
{% endfor %}
{% if None in addresses %}
{% do problem.append("The nodes do not know the address of each other. Each needs a non-forwarding interface of type fabric or shared.") %}
{% endif %}
{% endif %}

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

{% if problem %}
dualguard settings:
  test.fail_without_changes:
    - name: {{ problem | join(" ") | json }}
    - failhard: True
    - require:
      - file: {{ config_dir }}
{% endif %}

{% if certificate and certificate.get("key") %}
# The conductor has encrypted the key for the Salt key of this node.
{{ tls[1] }}:
  cmd.run:
    - name: |
        set -e
        umask 077
        new=$(mktemp {{ tls[1] }}.XXXXXX)
        trap 'rm -f "$new" "$new.salt"' EXIT
        # The SSR may keep this key in the format of SSH, which OpenSSL cannot read.
        cat "$SALT_KEY" >"$new.salt"
        if grep -q "BEGIN OPENSSH" "$new.salt"; then
          ssh-keygen -q -p -m PEM -P "" -N "" -f "$new.salt" >/dev/null
        fi
        printf %s "$ENCRYPTED" | base64 -d |
          openssl pkeyutl -decrypt -inkey "$new.salt" -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256 -pkeyopt rsa_mgf1_md:sha256 |
          openssl pkey -inform DER -out "$new"
        [ -s "$new" ]
        mv "$new" {{ tls[1] }}
    - env:
      - ENCRYPTED: {{ certificate["key"] | json }}
      - SALT_KEY: {{ opts["pki_dir"] ~ "/minion.pem" }}
      - CERTIFICATE: {{ certificate["certificate"] | json }}
    - unless: |
        [ "$(openssl pkey -in {{ tls[1] }} -pubout)" = "$(printf %s "$CERTIFICATE" | openssl x509 -noout -pubkey)" ]
    - require:
      - file: {{ config_dir }}
    - require_in:
      - service: dualguard-server

{{ tls[0] }}:
  file.managed:
    - mode: "0644"
    - contents: {{ certificate["certificate"] | json }}
    - require:
      - cmd: {{ tls[1] }}
    - require_in:
      - service: dualguard-server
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
        {%- for name, value in server | dictsort %}
        {{ name }} = {{ value }}
        {%- endfor %}
        {%- if pair %}
        [Peer]
        {%- for name in ["Listen", "Address"] %}
        {%- set address = addresses[loop.index0] | string %}
        {{ name }} = {{ "[" ~ address ~ "]" if ":" in address else address }}:{{ peer_port }}
        {%- endfor %}
        {%- endif %}
    - require:
      - file: {{ config_dir }}

{% if pair %}
# The nodes exchange all changes. Without server.conf, a node gets it from the
# other one, or both agree on new keys.
{% set other = addresses[1] | string %}
{% set rule = 'rule family="ipv%d" source address="%s" port port="%d" protocol="tcp" accept' % (6 if ":" in other else 4, other, peer_port) %}
dualguard firewall:
  cmd.run:
    - name: |
        device=$(ip -o route get {{ other }} | sed -n 's/.* dev \([^ ]*\).*/\1/p')
        zone=$(firewall-cmd --get-zone-of-interface="$device" 2>/dev/null || firewall-cmd --get-default-zone)
        firewall-cmd --zone="$zone" --add-rich-rule='{{ rule }}' &&
          firewall-cmd --permanent --zone="$zone" --add-rich-rule='{{ rule }}'
    - onlyif: firewall-cmd --state
    - unless: firewall-cmd --list-all-zones | grep -qF '{{ rule }}'
{% else %}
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

# The SSR keeps an existing interface on a commit and goes on calling the scripts
# with the old namespace. So the namespace gets the new name together with all that
# is in it, and the scripts of the SSR get the new name.
{{ script }}:
  file.managed:
    - follow_symlinks: False # a link could lead to the scripts of the SSR
    - mode: "0755"
    - makedirs: True
    - contents: |
        #!/bin/sh
        # Called as init, startup or shutdown by the SSR, by its own name by the server.
        old={{ old_namespace }} new={{ namespace }} interface={{ interface }}
        has() { ip netns exec $1 ip link show dev $interface >/dev/null 2>&1; }
        rename() (
            [ $old != $new ] && [ -e /run/netns/$old ] || exit 0
            flock 9
            if has $new; then
                ip netns delete $old
            elif has $old; then
                [ ! -e /run/netns/$new ] || ip netns delete $new
                touch /run/netns/$new &&
                    mount --bind /run/netns/$old /run/netns/$new &&
                    ip netns delete $old
            fi
        ) 9>/run/dualguard-interface.lock
        rename
        id=
        name=$(basename "$0")
        [ "$name" != dualguard-interface ] || exit 0
        for argument; do
            shift
            case $argument in
            --namespace=$old | --namespace=$old:*) argument=--namespace=$new${argument#--namespace=$old} ;;
            esac
            case $argument in
            --namespace=$new:*) id=${argument##*:} ;;
            --kni-gateway=*) echo "${argument#*=}" >{{ gateway }} ;; # for the monitoring
            esac
            set -- "$@" "$argument"
        done
        # The SSR gives the namespace an ID and seems to look for the interface there.
        # Its script does not notice a wrong ID, so then it has to make a new namespace.
        # The server must not keep the present one alive, because it can block the ID.
        running=
        if [ "$name" = init ] && [ -n "$id" ] && [ -e /run/netns/$new ] &&
            ! ip netns list | grep -qx "$new (id: $id)"; then
            ! systemctl is-active --quiet dualguard-server || running=yes
            systemctl stop dualguard-server
            ip -n $new link set $interface netns 1 2>/dev/null
            has $new || ip netns delete $new
            for _ in 1 2 3 4 5; do # the kernel frees the ID a little later
                ip netns list-id | grep -q "^nsid $id " || break
                sleep 1
            done
        fi
        {{ default_scripts }}/$name "$@"
        result=$?
        [ -z "$running" ] || systemctl start --no-block dualguard-server
        exit $result

{% for name in ["init", "startup", "shutdown"] %}
{{ script_dir }}/{{ name }}:
  file.symlink:
    - target: {{ script }}
    - makedirs: True
    - require:
      - file: {{ script }}
{% endfor %}

# The SSR calls this when the interface has been down for ten seconds. That
# happens after the first commit, when the interface is older than these
# scripts.
{{ script_dir }}/reinit:
  file.managed:
    - follow_symlinks: False # a link could lead to the scripts of the SSR
    - mode: "0755"
    - makedirs: True
    - contents: |
        #!/bin/sh
        {{ script_dir }}/init "$@" || exit
        systemctl is-enabled --quiet dualguard-server || exit 0
        # A server that waits for the interface goes on by itself. A restart would
        # make it wait from the beginning, each time the SSR calls this.
        [ "$(systemctl is-active dualguard-server)" != activating ] || exit 0
        # The server also survives when only the interface was down.
        [ "$({{ script_dir }}/monitoring)" != up ] || exit 0
        exec systemctl restart --no-block dualguard-server

# The SSR takes the interface down when this prints "down". With two nodes, the
# other one then gets the clients.
{{ script_dir }}/monitoring:
  file.managed:
    - follow_symlinks: False # a link could lead to the scripts of the SSR
    - mode: "0755"
    - makedirs: True
    - contents: |
        #!/bin/sh
        # Without the default route, packets arrive, but no answer leaves. The SSR sets
        # the route only in init, and it is lost when the interface goes down.
        route() {
            [ -z "$(ip -n {{ namespace }} route show default 2>/dev/null)" ] || return 0
            # Before the first init after an update, the gateway is not known. The
            # conductor gives the SSR the address before that of the server.
            gateway=$(cat {{ gateway }} 2>/dev/null) ||
                gateway=$(ip -n {{ namespace }} -o -4 address show dev {{ interface }} |
                    awk '{ split($4, a, "[./]"); print a[1] "." a[2] "." a[3] "." a[4] - 1; exit }')
            ip -n {{ namespace }} route replace default via "$gateway" dev {{ interface }} 2>/dev/null
        }
        # A restart of the server removes dg0 for a moment, so look again.
        for delay in 1 1 0; do
            if ip netns exec {{ namespace }} ip link show dev dg0 >/dev/null 2>&1 && route; then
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

# The commands in the PCLI and GUI. On a conductor, the file belongs to its package.
{{ command_dir }}/command:
  file.managed:
    - source: {{ source }}/command.py
    - mode: "0755"
    - makedirs: True

{% set commands = salt["cp.get_file_str"](source ~ "/commands.yaml", saltenv="plugins") | load_yaml %}
{% for command in commands %}
{{ command_dir }}/{{ command }}:
  file.symlink:
    - target: {{ command_dir }}/command
    - require:
      - file: {{ command_dir }}/command
{% endfor %}

{% if not conductor %}
{{ command_file }}:
  file.managed:
    - source: {{ source }}/commands.yaml
    - makedirs: True
{% endif %}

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
            {%- for path in tls if not path.startswith(config_dir ~ "/") %}
            {%- if loop.first %}
            files:
            {%- endif %}
              - {{ path }}
            {%- endfor %}

# BindsTo and WantedBy: the namespace goes away with the SSR, so the server must
# stop and start together with it.
/etc/systemd/system/dualguard-server.service:
  file.managed:
    - contents: |
        [Unit]
        Description=DualGuard VPN server for Session Smart Router
        After=128T.service
        BindsTo=128T.service

        [Service]
        ExecStartPre=/bin/sh -c 'sha256sum {{ binary }} {{ config_dir }}/local.conf /etc/systemd/system/dualguard-server.service >{{ loaded }}'
        # No RuntimeDirectory: systemd would delete the sessions in it on every restart.
        # After a commit, the interface can appear later than this service.
        ExecStartPre=/bin/sh -c 'for i in $(seq 60); do {{ script }}; ip netns exec {{ namespace }} ip link show dev {{ interface }} >/dev/null 2>&1 && exit; sleep 1; done; echo "The interface {{ interface }} is missing."; exit 1'
        ExecStart=/usr/sbin/ip netns exec {{ namespace }} {{ binary }} run
        ExecReload={{ binary }} reload
        Restart=on-failure
        RestartSec=5

        [Install]
        WantedBy=multi-user.target 128T.service

# The next two look at the present state instead of the changes in this run. An
# earlier run may have been interrupted after it had replaced the files.
dualguard daemon-reload:
  cmd.run:
    - name: systemctl daemon-reload
    - unless: '[ "$(systemctl show -p NeedDaemonReload --value dualguard-server)" = no ]'
    - require:
      - file: /etc/systemd/system/dualguard-server.service

dualguard-server:
  service.enabled:
    - require:
      - cmd: dualguard daemon-reload
      - file: {{ script_dir }}/monitoring
      - file: {{ script }}

# Starts the server, or restarts it when it runs with other files. Sessions
# continue. --no-block: the interface may need this run to finish first.
dualguard restart:
  cmd.run:
    - name: systemctl restart --no-block dualguard-server
    - unless: systemctl is-active dualguard-server | grep -qE '^(active|activating)' && sha256sum --check --status {{ loaded }}
    - require:
      - service: dualguard-server
      - file: dualguard binary
      - file: {{ config_dir }}/local.conf

{% elif committed and exists("/etc/systemd/system/dualguard-server.service") %}
# The keys and users stay in {{ config_dir }} and {{ state_dir }}, also after an
# upgrade.
dualguard-server:
  service.dead:
    - enable: False

{% for path in [
  binary,
  state_script,
  script,
  command_dir,
  script_dir,
  plugins ~ "/state/128T-dualguard.yaml",
  "/var/lib/128technology/kni/host/" ~ interface ~ ".conf",
  "/etc/systemd/system/dualguard-server.service",
] + ([] if conductor else [command_file]) %}
{{ path }}:
  file.absent:
    - require:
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
