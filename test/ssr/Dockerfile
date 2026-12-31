# A simulated SSR: just enough of its interfaces for test/ssr.sh.
ARG IMAGE
FROM ${IMAGE}
RUN dnf install -y -q systemd procps-ng iproute iptables-nft python3-pip kmod rpm-build openssl openssh ca-certificates firewalld && pip3 install -q "salt==3006.9" "setuptools<70" msgpack==1.0.8 distro looseversion packaging psutil PyYAML Jinja2 MarkupSafe requests pycryptodomex
COPY api.spec /tmp/
RUN rpmbuild --quiet -bb /tmp/api.spec && rpm -i /root/rpmbuild/RPMS/noarch/*.rpm
COPY minion /etc/salt/minion
COPY pillar_data.py /var/lib/128technology/plugins/salt/_modules/
COPY t128_pkg.py /var/lib/128technology/plugins/salt/_states/
COPY init /etc/128technology/plugins/network-scripts/default/kni_namespace/init
COPY ssr-interface /usr/local/bin/
COPY 128T.service /etc/systemd/system/
RUN chmod +x /usr/local/bin/ssr-interface /etc/128technology/plugins/network-scripts/default/kni_namespace/init && \
    cd /etc/128technology/plugins/network-scripts/default/kni_namespace && ln -s init startup && ln -s init shutdown && \
    printf '#!/bin/sh\nexit 0\n' >/usr/local/sbin/modinfo && chmod +x /usr/local/sbin/modinfo && systemctl enable -q 128T firewalld
CMD ["/usr/sbin/init"]
