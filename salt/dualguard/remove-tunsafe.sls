# Removes what the states of https://github.com/majes-git/ssr-tunsafe installed.
# /etc/128technology/tunsafe stays, because it holds the keys for a way back.
# Delete the tunsafe interface from the configuration of the SSR first.

ssr-tunsafe:
  service.dead:
    - enable: False

tunsafe cronjob:
  cron.absent:
    - name: /usr/bin/salt-call state.apply update-tunsafe-config
    - user: root

{% for path in [
  "/etc/systemd/system/ssr-tunsafe.service",
  "/etc/128technology/plugins/network-scripts/host/tunsafe",
  "/var/lib/128technology/kni/host/tunsafe.conf",
  "/usr/local/sbin/tunsafe",
  "/usr/local/sbin/update-tunsafe-config.bash",
  "/var/lib/tunsafe",
] %}
{{ path }}:
  file.absent:
    - require:
      - service: ssr-tunsafe
{% endfor %}

tunsafe daemon-reload:
  cmd.run:
    - name: systemctl daemon-reload
    - onchanges:
      - file: /etc/systemd/system/ssr-tunsafe.service
