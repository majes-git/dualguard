#!/usr/bin/python3
"""Turns the dualguard section of a router into configuration of the SSR.

The conductor runs this on every commit, in one of three ways:

  generate_config --path FILE --mode json   the interface, services and routes
  generate_pillar --path FILE               the settings for the Salt state
  validator --path FILE                     problems in the configuration

FILE is the configuration, in JSON or, for generate_pillar, in XML.
"""

import argparse
import ipaddress
import json
import logging
import os
import pathlib
import sys
import xml.etree.ElementTree as ElementTree

NAME = "dualguard"  # also the interface and its network namespace
DATA_DIR = pathlib.Path("/var/lib/128technology/plugins/salt/data") / NAME
LOG_FILE = pathlib.Path("/var/log/128technology/plugins/dualguard.log")
DEFAULTS = {
    "enabled": True,
    "role": "active",
    "port": 51820,
    "login-port": 51821,
    "mtu": 1420,
    "session-lifetime": 12,
    "tls-fallback": False,
    "loopback-address": "169.254.141.4/30",
}
LISTS = {"service-address", "address", "route", "dns-server"}
XMLNS = {
    "authy": "http://128technology.com/t128/config/authority-config",
    "sys": "http://128technology.com/t128/config/system-config",
    NAME: "http://128technology.com/t128/plugins/dualguard",
}
log = logging.getLogger(NAME)


class Settings:
    """The dualguard section of a router, with defaults."""

    def __init__(self, values):
        self.values = values

    def __getitem__(self, name):
        value = self.values.get(name)
        if name in LISTS:
            return [value] if isinstance(value, str) else value or []
        if value is None:
            return DEFAULTS.get(name)
        if isinstance(DEFAULTS.get(name), bool):
            return str(value).lower() == "true"
        return value

    def port(self, name):
        return int(self[name]) if self[name] else None

    @property
    def web(self):
        """Whether the server listens on TCP port 443."""
        return bool(self["web-url"]) or self["tls-fallback"]

    def loopback(self):
        """The addresses of the router and of the server between them."""
        network = ipaddress.ip_network(self["loopback-address"], strict=False)
        first = 0 if network.prefixlen == 31 else 1
        return str(network[first]), str(network[first + 1]), network.prefixlen

    def node(self, names):
        """The node that runs the server, or None if that is ambiguous."""
        if self["node-name"]:
            return self["node-name"]
        return names[0] if len(names) == 1 else None


def server_settings(s):
    """The [Server] section of local.conf."""
    server = {
        "Endpoint": s["endpoint"],
        "Issuer": s["issuer"],
        "Port": s.port("port"),
        "LoginPort": s.port("login-port"),
        "Address": ", ".join(s["address"]),
        "Routes": ", ".join(s["route"] or ["0.0.0.0/0", "::/0"]),
        "DNS": ", ".join(s["dns-server"]),
        "MTU": s["mtu"],
        "SessionLifetime": "%sh" % s["session-lifetime"],
        "WebURL": s["web-url"],
        "Fallback": "yes" if s["tls-fallback"] else "no",
        "APIListen": ":%d" % s.port("api-port") if s["api-port"] else None,
        "UIListen": ":%d" % s.port("ui-port") if s["ui-port"] else None,
    }
    # A line break would start another setting.
    return {k: " ".join(str(v).split()) for k, v in server.items() if v}


def generate_config(config):
    """Returns the operations that add the generated elements."""
    operations = []

    def add(path, value):
        operations.append({"type": "create_path", "path": path, "value": value})

    for router in config["config"]["authority"].get("router", []):
        s = Settings(router.get(NAME) or {})
        node = s.node([n["name"] for n in router.get("node", [])])
        if NAME not in router or not s["enabled"] or not node:
            continue
        path = "config/authority/router/" + router["name"]
        description = "Auto generated for " + NAME
        address, gateway, prefix = s.loopback()

        interface = {
            "name": NAME,
            "type": "external",
            "address": [{"ip-address": address, "prefix-length": prefix, "gateway": gateway}],
        }
        if s["neighborhood"]:
            interface["neighborhood"] = [{"name": s["neighborhood"]}]
            interface["inter-router-security"] = "internal"
        if s["tenant-prefixes"]:
            interface["tenant-prefixes"] = [
                {"tenant": t["tenant"], "source-address": t["source-address"]} for t in s["tenant-prefixes"]
            ]
        add("%s/node/%s/device-interface/%s" % (path, node, NAME), {
            "name": NAME,
            "description": description,
            "type": "host",
            "network-namespace": NAME,
            "network-interface": [interface],
        })

        def service(suffix, scope, transports, policies):
            name = "-".join([NAME, router["name"]] + suffix)
            add("config/authority/service/" + name, {
                "name": name,
                "description": description,
                "scope": scope,
                "address": s["service-address"],
                "transport": [
                    {"protocol": protocol, "port-range": [{"start-port": p, "end-port": p} for p in sorted(ports)]}
                    for protocol, ports in transports
                ],
                "access-policy": policies,
                "share-service-routes": False,
                "applies-to": [{"type": "router", "router-name": [router["name"]]}],
            })
            add("%s/service-route/%s" % (path, name), {
                "name": name,
                "service-name": name,
                "nat-target": gateway,
                "next-hop": [{"node-name": node, "interface": NAME, "gateway-ip": gateway}],
            })

        transports = [("udp", {s.port("port"), s.port("login-port")})]
        if s.web:
            transports.append(("tcp", {443}))
        service([], "public", transports, [])
        management = {s.port(p) for p in ("api-port", "ui-port") if s[p]}
        if management:
            service(["management"], "private", [("tcp", management)], s["management-access"] or [])
    return operations


def generate_pillar(root):
    """Writes the settings of all nodes and returns the asset IDs with changes."""
    changed = []
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    for router in root.iter("{%s}router" % XMLNS["authy"]):
        nodes = router.findall("sys:node", XMLNS)
        section = router.find("%s:%s" % (NAME, NAME), XMLNS)
        values = {}
        for e in section if section is not None else []:
            name = e.tag.split("}")[-1]
            if name in LISTS:
                values.setdefault(name, []).append(e.text)
            elif not len(e):
                values[name] = e.text
        s = Settings(values)
        active = s.node([n.findtext("sys:name", None, XMLNS) for n in nodes])
        for node in nodes:
            asset = node.findtext("sys:asset-id", None, XMLNS)
            if not asset:
                continue
            data = {}
            if section is not None and s["enabled"] and node.findtext("sys:name", None, XMLNS) == active:
                data = {"role": s["role"], "server": server_settings(s)}
                if s["sync-from"]:
                    data["sync-from"] = s["sync-from"]
            path = DATA_DIR / (asset + ".sls")
            text = json.dumps(data, indent=2, sort_keys=True) + "\n"  # JSON is also YAML
            if not path.exists() or path.read_text() != text:
                # Every router can read these files, so no secrets belong here.
                path.write_text(text)
                changed.append(asset)
    return changed


def validate(config):
    """Returns the problems that the data model does not catch."""
    errors, warnings = [], []
    for router in config["config"]["authority"].get("router", []):
        if NAME not in router:
            continue
        s = Settings(router[NAME] or {})
        path = "config/authority/router/%s/%s" % (router["name"], NAME)

        def report(problems, message, leaf="", kind="invalid-value"):
            problems.append({
                "type": kind, "path": path + ("/" + leaf if leaf else ""), "node_name": None, "message": message,
            })

        if not s["enabled"]:
            continue
        if not s.node([n["name"] for n in router.get("node", [])]):
            report(errors, "node-name is required, because the router does not have exactly one node", "node-name")
        if s["role"] == "standby" and not s["sync-from"]:
            report(errors, "a standby router needs sync-from", "sync-from")
        if s["sync-from"] and not s["api-port"]:
            report(errors, "the other router needs the REST API of this one, so set api-port", "api-port")
        if s.port("port") == s.port("login-port"):
            report(errors, "port and login-port must differ", "login-port")
        tcp = [p for p in ("api-port", "ui-port") if s[p]]
        ports = [s.port(p) for p in tcp] + ([443] if s.web else [])
        if len(set(ports)) != len(ports):
            report(errors, "api-port and ui-port must differ, also from 443 if web-url or tls-fallback is set", tcp[-1])
        if tcp and not s["management-access"]:
            report(errors, "nobody can reach the REST API and the management UI without management-access",
                   "management-access")
        versions = [ipaddress.ip_interface(a).version for a in s["address"]]
        if len(set(versions)) != len(versions):
            report(errors, "only one address for IPv4 and one for IPv6 are possible", "address")
        if ipaddress.ip_network(s["loopback-address"], strict=False).prefixlen > 31:
            report(errors, "loopback-address needs at least two addresses", "loopback-address")
        networks = [ipaddress.ip_interface(a).network for a in s["address"]]
        for t in s["tenant-prefixes"] or []:
            for source in t.get("source-address", []):
                source = ipaddress.ip_network(source, strict=False)
                if not any(n.version == source.version and source.subnet_of(n) for n in networks):
                    report(errors, "%s is outside of the networks in address" % source, "tenant-prefixes/" + t["tenant"])
        if not s["tenant-prefixes"] and not s["neighborhood"]:
            report(warnings, "the users belong to no tenant without tenant-prefixes or neighborhood",
                   "tenant-prefixes")
    return {"errors": errors, "warnings": warnings}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=["generate_config", "generate_pillar", "validator"])
    parser.add_argument("-p", "--path", type=pathlib.Path, required=True)
    parser.add_argument("-m", "--mode")
    args = parser.parse_args()
    try:
        LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        logging.basicConfig(filename=str(LOG_FILE), level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    except OSError:
        logging.basicConfig(level=logging.INFO)
    try:
        if args.command == "generate_pillar":
            changed = generate_pillar(ElementTree.parse(str(args.path)).getroot())
            print(*changed)
            log.info("%s: changed for %s", args.command, changed)
            return 0
        config = json.loads(args.path.read_text())
        if args.command == "validator":
            result = validate(config)
            print(json.dumps(result))
            log.info("%s: %s", args.command, result)
            return 0
        if args.mode != "json":
            log.error("mode %s is not supported", args.mode)
            return 1
        operations = generate_config(config)
        if operations:
            print(json.dumps(operations))
        log.info("%s: %d elements", args.command, len(operations))
        return 0
    except Exception as err:  # the conductor only shows that it failed
        log.exception("%s failed", args.command)
        print("dualguard: %s: %s" % (args.command, err), file=sys.stderr)
        return 1


if __name__ == "__main__":
    os.umask(0o022)
    sys.exit(main())
