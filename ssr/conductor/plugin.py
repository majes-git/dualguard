#!/usr/bin/python3
"""Turns the dualguard section of a router into configuration of the SSR.

The conductor runs this on every commit, in one of three ways:

  generate_config --path FILE --mode json   the interfaces, services and routes
  generate_pillar --path FILE               the settings for the Salt state
  validator --path FILE                     problems in the configuration

FILE is the configuration, in JSON or, for generate_pillar, in XML.
"""

import argparse
import base64
import concurrent.futures
import functools
import hashlib
import ipaddress
import json
import logging
import os
import pathlib
import re
import socket
import subprocess
import sys
import tempfile
import textwrap
import xml.etree.ElementTree as ElementTree

NAME = "dualguard"
DATA_DIR = pathlib.Path("/var/lib/128technology/plugins/salt/data") / NAME
# The addresses that DNS had for each endpoint, for commits while it does not answer.
ADDRESS_FILE = pathlib.Path("/var/lib/128technology/plugins/dualguard-addresses.json")
# Exists while a router has the settings of the plugin. Without the data model, the
# conductor could not read them, so the removal of the package keeps it then.
CONFIGURED_FILE = pathlib.Path("/var/lib/128technology/plugins/dualguard-configured")
# Certificates and keys that the conductor made for the REST API, by router.
CERTIFICATE_DIR = pathlib.Path("/etc/128technology/dualguard-certificates")
CERTIFICATE_DAYS = 3650
RENEW_DAYS = 365  # only a commit renews, so this is early
# The public keys of the routers, which are Salt minions.
MINION_DIRS = [pathlib.Path(p) for p in (
    "/etc/128technology/salt/pki/master/minions", "/etc/salt/pki/master/minions")]
LOG_FILE = pathlib.Path("/var/log/128technology/plugins/dualguard.log")
DEFAULTS = {
    "enabled": True,
    "port": 51820,
    "login-port": 51821,
    "loopback-address": "169.254.141.4/30",
    "passkey": False,
    "tls-cert": "/etc/128technology/dualguard/tls.certificate",
    "tls-key": "/etc/128technology/dualguard/tls.key",
    "mtu": 1420,
    "client-scripts": False,
    "session-lifetime": 12,
}
LISTS = {
    "router", "node", "device-interface", "network-interface", "address",
    "service-address", "additional-route", "dns-server", "dns-domain", "api-access",
    "forbidden-factor", "tenant-mapping", "basic-subnet", "basic-route", "basic-dns-server", "basic-dns-domain",
}
API_PORT = 8444
log = logging.getLogger(NAME)


class Settings:
    """The dualguard section of a router, with defaults."""

    def __init__(self, router):
        section = router.get(NAME) or {}
        self.values = dict(section.get("advanced") or {}, **section)
        self.nodes = sorted(router.get("node", []), key=lambda n: n["name"])

    def __getitem__(self, name):
        value = self.values.get(name)
        if name in LISTS:
            return [value] if isinstance(value, str) else value or []
        if value is None:
            return DEFAULTS.get(name)
        if isinstance(DEFAULTS.get(name), bool):
            return str(value).lower() == "true"
        return value

    @property
    def subnet(self):
        """The network of the users."""
        return ipaddress.ip_network(self["tunnel-subnet"], strict=False)

    @property
    def server_address(self):
        """The address of the server. Users can have any address when tunnel-subnet
        is a single one, because the server then has no network to choose from."""
        return self.subnet[0 if self.manual else 1]

    @property
    def manual(self):
        return self.subnet.num_addresses == 1

    @property
    def basic_subnets(self):
        """The networks of the devices without a second factor."""
        return [ipaddress.ip_network(n, strict=False) for n in self["basic-subnet"]]

    @property
    def mappings(self):
        """The networks in tenant-mapping with their tenants."""
        return [(ipaddress.ip_network(m["subnet"], strict=False), m["tenant"]) for m in self["tenant-mapping"]]

    @property
    def tenant_prefixes(self):
        """The source addresses of each tenant. They never overlap, because the SSR
        does not document which tenant would win."""
        networks = dict(self.mappings)
        if self["tunnel-tenant"]:
            networks.setdefault(self.subnet, self["tunnel-tenant"])
        tenants = {}
        for network, tenant in networks.items():
            parts = [network]
            for other in networks:
                if networks[other] != tenant and other != network and inside(other, network):
                    parts = [p for part in parts for p in without(part, other)]
            tenants.setdefault(tenant, []).extend(parts)
        return [{"tenant": t, "source-address": [
            str(n) for v in (4, 6) for n in ipaddress.collapse_addresses(p for p in tenants[t] if p.version == v)
        ]} for t in sorted(tenants) if tenants[t]]

    @property
    def service_addresses(self):
        """The addresses of the services: those in the configuration and those
        of the endpoint."""
        given = self["service-address"]
        networks = [ipaddress.ip_network(a, strict=False) for a in given]
        return given + [a + "/32" for a in endpoint_addresses(self["endpoint"])
                        if not any(ipaddress.ip_address(a) in n for n in networks)]

    @property
    def own_certificate(self):
        """Whether the administrator puts a certificate on the router. Browsers
        only accept passkeys with one that they trust."""
        return self["passkey"] or any(self[n] != DEFAULTS[n] for n in ("tls-cert", "tls-key"))

    def loopback(self, number):
        """The addresses of the SSR and of the server on a node, 0 or 1."""
        network = ipaddress.ip_network(self["loopback-address"], strict=False)
        first = int(network[0]) + number * network.num_addresses + (0 if network.prefixlen == 31 else 1)
        return str(ipaddress.ip_address(first)), str(ipaddress.ip_address(first + 1)), network.prefixlen


def without(network, other):
    """Returns the parts of a network that are not in the other one."""
    if inside(network, other):
        return []
    return list(network.address_exclude(other)) if inside(other, network) else [network]


def inside(network, other):
    """Whether a network is in the other one. subnet_of needs Python 3.7."""
    return network.version == other.version and network.prefixlen >= other.prefixlen and network.overlaps(other)


def lookup(name):
    """Returns the IPv4 addresses of a name in DNS. The network between the SSR
    and the server has no IPv6, so the services cannot use others."""
    try:
        found = {i[4][0] for i in socket.getaddrinfo(name, None, socket.AF_INET, socket.SOCK_DGRAM)}
    except (OSError, UnicodeError) as err:
        log.warning("%s: %s", name, err)
        return []
    # /etc/hosts can have the name with an address that is only valid on the conductor.
    addresses = [a for a in map(ipaddress.ip_address, found)
                 if not (a.is_loopback or a.is_unspecified or a.is_link_local or a.is_multicast)]
    return [str(a) for a in sorted(addresses)]


@functools.lru_cache(maxsize=None)  # the same answer for the whole run
def endpoint_addresses(endpoint):
    """Returns the IPv4 addresses of an endpoint, from the last commit when DNS
    does not answer."""
    if is_address(endpoint):
        return [endpoint] if ipaddress.ip_address(endpoint).version == 4 else []
    return lookup(endpoint) or saved_addresses().get(endpoint, [])


def saved_addresses():
    try:
        return json.loads(ADDRESS_FILE.read_text())
    except (OSError, ValueError):
        return {}


def resolve(config):
    """Looks up all endpoints at the same time and saves the result."""
    names = sorted({s["endpoint"] for _, s in enabled_routers(config)})
    if not names:
        return
    with concurrent.futures.ThreadPoolExecutor(min(len(names), 32)) as pool:
        found = dict(zip(names, pool.map(endpoint_addresses, names)))
    found = {name: addresses for name, addresses in found.items() if addresses and not is_address(name)}
    saved = saved_addresses()
    found = dict(saved, **found)
    if found != saved:
        try:
            write(ADDRESS_FILE, (json.dumps(found, indent=2) + "\n").encode(), 0o644)
        except OSError as err:
            log.warning("cannot save the addresses: %s", err)


def enabled_routers(config):
    """The routers with a server, and their settings."""
    for router in config["config"]["authority"].get("router", []):
        s = Settings(router)
        if NAME in router and s["enabled"]:
            yield router, s


def server_settings(s):
    """The [Server] section of local.conf."""
    web_url = s["web-url"] or "https://" + url_host(s["endpoint"])
    server = {
        "Endpoint": s["endpoint"],
        "Issuer": s["issuer"],
        "Port": s["port"],
        "LoginPort": s["login-port"],
        "Address": "%s/%d" % (s.server_address, s.subnet.prefixlen),
        "Routes": ", ".join([str(s.subnet)] + s["additional-route"]),
        "DNS": ", ".join(s["dns-server"]),
        "DNSDomains": ", ".join(s["dns-domain"]),
        "BasicAddress": ", ".join(map(str, s.basic_subnets)),
        "BasicRoutes": ", ".join(s["basic-route"]),
        "BasicDNS": ", ".join(s["basic-dns-server"]),
        "BasicDNSDomains": ", ".join(s["basic-dns-domain"]),
        "MTU": s["mtu"],
        "ClientCommands": "yes" if s["client-scripts"] else None,
        "ClientMetric": s["client-metric"],
        "Forbid2FA": ", ".join(f.replace("-", "_") for f in s["forbidden-factor"]),
        "SessionLifetime": "%sh" % s["session-lifetime"],
        "WebURL": web_url if s["passkey"] else None,
        "WebTLS": "%s %s" % (s["tls-cert"], s["tls-key"]),
        "Fallback": "no",
        "APIListen": ":%d" % API_PORT,
    }
    # A line break would start another setting.
    return {k: " ".join(str(v).split()) for k, v in server.items() if v}


def url_host(endpoint):
    return "[%s]" % endpoint if ":" in endpoint else endpoint


def control_address(node):
    """The address for the other node of the router, or None if it is unclear."""
    for device in node.get("device-interface", []):
        if str(device.get("forwarding", True)).lower() == "true":
            continue
        for interface in device.get("network-interface", []):
            if interface.get("type") in ("fabric", "shared") and interface.get("address"):
                return interface["address"][0].get("ip-address")
    return None


def generate_config(config):
    """Returns the operations that add the generated elements."""
    operations = []
    resolve(config)
    description = "Auto generated for " + NAME

    def add(path, value):
        operations.append({"type": "create_path", "path": path, "value": value})

    for router, s in enabled_routers(config):
        path = "config/authority/router/" + router["name"]
        servers = []
        for number, node in enumerate(s.nodes):
            address, gateway, prefix = s.loopback(number)
            servers.append((node["name"], gateway))
            add("%s/node/%s/device-interface/%s" % (path, node["name"], NAME), {
                "name": NAME,
                "description": description,
                "type": "host",
                "network-namespace": NAME,  # the server has dg0 in there
                "network-interface": [{
                    "name": NAME,
                    "type": "external",
                    "address": [{"ip-address": address, "prefix-length": prefix, "gateway": gateway}],
                    "tenant-prefixes": s.tenant_prefixes,
                }],
            })

        addresses = s.service_addresses
        if not addresses:
            continue  # the validator explains it

        def service(suffix, scope, transports, tenants=()):
            name = "-".join([NAME, router["name"]] + suffix)
            add("config/authority/service/" + name, {
                "name": name,
                "description": description,
                "scope": scope,
                "address": addresses,
                "transport": [
                    {"protocol": protocol, "port-range": [{"start-port": p, "end-port": p} for p in sorted(ports)]}
                    for protocol, ports in transports
                ],
                "access-policy": [{"source": t, "permission": "allow"} for t in tenants],
                "share-service-routes": False,
                "applies-to": [{"type": "router", "router-name": [router["name"]]}],
            })
            # The servers on both nodes know all sessions, so each can take over.
            for node, gateway in servers:
                route = name if len(servers) == 1 else "%s-%s" % (name, node)
                value = {
                    "name": route,
                    "service-name": name,
                    "nat-target": gateway,
                    "next-hop": [{"node-name": node, "interface": NAME, "gateway-ip": gateway}],
                }
                if len(servers) > 1:
                    value["enable-failover"] = True
                add("%s/service-route/%s" % (path, route), value)

        transports = [("udp", {int(s["port"]), int(s["login-port"])})]
        if s["passkey"]:
            transports.append(("tcp", {443}))
        service([], "public", transports)
        if s["api-access"]:
            service(["api"], "private", [("tcp", {API_PORT})], s["api-access"])
    return operations


def openssl(*args, data=None):
    # The conductor may bring libraries of its own, which are not for this program.
    env = {k: v for k, v in os.environ.items() if k not in ("LD_LIBRARY_PATH", "LD_PRELOAD", "OPENSSL_CONF")}
    result = subprocess.run(["openssl"] + [str(a) for a in args], input=data, env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode:
        raise RuntimeError("openssl %s: %s" % (args[0], result.stderr.decode(errors="replace").strip()))
    return result.stdout


def write(path, text, mode):
    """Replaces a file at once."""
    new = path.with_name("." + path.name + ".new")
    if new.exists():
        new.unlink()
    with os.fdopen(os.open(str(new), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode), "wb") as f:
        f.write(text)
    new.replace(path)


def certificate(name, s):
    """Returns the files with the certificate and the key for the REST API of a
    router. The key always stays the same, because the nodes recognize each
    other by it. Another endpoint or address needs a new certificate."""
    CERTIFICATE_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    cert, key, names_file = (CERTIFICATE_DIR / (name + suffix) for suffix in (".pem", ".key", ".names"))
    addresses = [str(ipaddress.ip_interface(a).ip) for a in s["service-address"]]
    if is_address(s["endpoint"]):
        addresses.insert(0, str(ipaddress.ip_address(s["endpoint"])))
    addresses += endpoint_addresses(s["endpoint"])
    names = ["IP:" + a for a in dict.fromkeys(addresses)]
    if not is_address(s["endpoint"]):
        names.insert(0, "DNS:" + s["endpoint"])
    names = ",".join(names)

    current = cert.exists() and names_file.exists() and names_file.read_text() == names
    if not key.exists():
        current = False
        write(key, openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
                           "-pkeyopt", "ec_param_enc:named_curve"), 0o600)
    if current:
        try:
            openssl("x509", "-in", cert, "-noout", "-checkend", RENEW_DAYS * 86400)
        except RuntimeError:
            current = False
    if not current:
        with tempfile.NamedTemporaryFile("w", suffix=".cnf") as f:
            f.write("""[req]
distinguished_name = name
x509_extensions = extensions
prompt = no
[name]
CN = DualGuard REST API
[extensions]
subjectAltName = %s
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
""" % names)
            f.flush()
            write(cert, openssl("req", "-x509", "-new", "-sha256", "-key", key, "-days", CERTIFICATE_DAYS,
                                "-config", f.name), 0o644)
        write(names_file, names.encode(), 0o644)
        log.info("new certificate for %s: %s", name, names)
    return cert, key


def public_key(text):
    """Returns an RSA key as PEM, for OpenSSL. The SSR keeps the keys of its
    routers in the format of SSH, a usual Salt master as PEM."""
    match = re.search(r"-----BEGIN ([A-Z ]+)-----(.*?)-----END \1-----", text, re.DOTALL)
    if match:
        kind, body = match.group(1), "".join(match.group(2).split())
    elif text.split()[:1] == ["ssh-rsa"]:
        data, parts = base64.b64decode(text.split()[1]), []
        while data:  # the type, the exponent and the modulus, each after its length
            size = int.from_bytes(data[:4], "big")
            parts.append(data[4:4 + size])
            data = data[4 + size:]

        def der(tag, value):
            size = len(value).to_bytes(2, "big")
            return bytes([tag]) + (size[1:] if len(value) < 128 else b"\x82" + size) + value

        _, exponent, modulus = parts
        kind = "RSA PUBLIC KEY"
        body = base64.b64encode(der(0x30, der(0x02, modulus) + der(0x02, exponent))).decode()
    else:
        raise RuntimeError("the Salt key of the node has an unknown format")
    return "-----BEGIN {0}-----\n{1}\n-----END {0}-----\n".format(kind, "\n".join(textwrap.wrap(body, 64)))


def encrypted_certificate(name, s, asset, old):
    """Returns the certificate, and its key so that only this node can read it."""
    cert, key = certificate(name, s)
    result = {"certificate": cert.read_text(), "key": None}
    public = next((d / asset for d in MINION_DIRS if (d / asset).is_file()), None)
    if not public:
        log.warning("the Salt key of %s is unknown", asset)
        return result
    # The result is different each time, so keep it while nothing has changed.
    source = hashlib.sha256(public.read_bytes() + key.read_bytes()).hexdigest()
    result["source"] = source
    if (old or {}).get("source") == source and old.get("key"):
        result["key"] = old["key"]
        return result
    der = openssl("pkcs8", "-topk8", "-nocrypt", "-in", key, "-outform", "DER")
    with tempfile.NamedTemporaryFile() as f:
        f.write(public_key(public.read_text(errors="replace")).encode())
        f.flush()
        result["key"] = base64.b64encode(openssl(
            "pkeyutl", "-encrypt", "-pubin", "-inkey", f.name, "-pkeyopt", "rsa_padding_mode:oaep",
            "-pkeyopt", "rsa_oaep_md:sha256", "-pkeyopt", "rsa_mgf1_md:sha256", data=der)).decode()
    return result


def generate_pillar(config):
    """Writes the settings of all nodes and returns the asset IDs with changes."""
    changed = []
    try:
        if any(NAME in router for router in config["config"]["authority"].get("router", [])):
            CONFIGURED_FILE.touch()
        elif CONFIGURED_FILE.exists():
            CONFIGURED_FILE.unlink()
    except OSError as err:
        log.warning("%s: %s", CONFIGURED_FILE, err)
    resolve(config)
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    settings = {router["name"]: s for router, s in enabled_routers(config)}
    for router in config["config"]["authority"].get("router", []):
        s = settings.get(router["name"])
        for node in router.get("node", []):
            if not node.get("asset-id"):
                continue
            path = DATA_DIR / (node["asset-id"] + ".sls")
            before = path.read_text() if path.exists() else None
            data = {}
            if s:
                data["server"] = server_settings(s)
                data["namespace"] = NAME  # for routers that still have the files of 1.4.5 to 1.4.14
                data["tls"] = [s["tls-cert"], s["tls-key"]]
                if not s.own_certificate:
                    old = json.loads(before).get("certificate") if before else None
                    try:
                        data["certificate"] = encrypted_certificate(router["name"], s, node["asset-id"], old)
                    except Exception as err:  # the other settings and routers still get their data
                        log.exception("certificate for %s", router["name"])
                        data["certificate"] = {"error": str(err).splitlines()[0] if str(err) else repr(err)}
                for other in s.nodes:
                    if other["name"] != node["name"]:
                        data["pair"] = [
                            {"node": n["name"], "address": control_address(n)} for n in (node, other)
                        ]
            text = json.dumps(data, indent=2, sort_keys=True) + "\n"  # JSON is also YAML
            if before != text:
                # Every router can read these files, so secrets must be encrypted.
                path.write_text(text)
                changed.append(node["asset-id"])
    return changed


def from_xml(element):
    """Converts the XML of the configuration to what its JSON contains."""
    if not len(element):
        return element.text
    values = {}
    for child in element:
        name = child.tag.split("}")[-1]
        if name in LISTS:
            values.setdefault(name, []).append(from_xml(child))
        else:
            values[name] = from_xml(child)
    return values


def validate(config):
    """Returns the problems that the data model does not catch."""
    errors = []
    resolve(config)
    for router, s in enabled_routers(config):
        path = "config/authority/router/%s/%s" % (router["name"], NAME)

        def error(message, leaf):
            errors.append({
                "type": "invalid-value", "path": path + "/" + leaf, "node_name": None, "message": message,
            })

        if len(s.nodes) > 2:
            error("a router with more than two nodes is not supported", "enabled")
        if not s.service_addresses:
            error("the conductor finds no IPv4 address for %s in DNS. Correct the name or DNS, or set service-address"
                  % s["endpoint"], "endpoint")
        if int(s["port"]) == int(s["login-port"]):
            error("port and login-port must differ", "login-port")
        if 1 < s.subnet.num_addresses < 4:
            error("tunnel-subnet needs room for the server and the users, or a single address like 10.0.0.1/32",
                  "tunnel-subnet")
        networks = [n for n, _ in s.mappings]
        if not networks and s.manual:
            error("with a single address in tunnel-subnet, the networks of the users belong in tenant-mapping",
                  "advanced/tenant-mapping")
        elif not networks and not s["tunnel-tenant"]:
            error("the users need a tenant, in tunnel-tenant or in tenant-mapping", "tunnel-tenant")
        for network in sorted(set(networks), key=str):
            if networks.count(network) > 1:
                error("tenant-mapping has %s twice" % network, "advanced/tenant-mapping")
            if network.version != s.subnet.version:
                error("%s in tenant-mapping needs the IP version of tunnel-subnet" % network, "advanced/tenant-mapping")
            elif not s.manual and not any(inside(network, n) for n in [s.subnet] + s.basic_subnets):
                error("%s in tenant-mapping is outside of tunnel-subnet and basic-subnet. Users can only have such addresses with a "
                      "single address in tunnel-subnet, like 10.0.0.1/32" % network, "advanced/tenant-mapping")
        for network in s.basic_subnets:
            if network.num_addresses < 4:
                error("basic-subnet %s needs room for several devices" % network, "advanced/basic-subnet")
            elif network.version != s.subnet.version:
                error("basic-subnet %s needs the IP version of tunnel-subnet" % network, "advanced/basic-subnet")
            elif not inside(network, s.subnet) and not any(network.overlaps(n) for n in networks if n.version == network.version):
                error("the devices in basic-subnet %s need a tenant in tenant-mapping" % network, "advanced/basic-subnet")
        loopback = ipaddress.ip_network(s["loopback-address"], strict=False)
        if loopback.prefixlen > 31:
            error("loopback-address needs at least two addresses", "loopback-address")
        elif any(loopback.version == n.version and loopback.overlaps(n) for n in [s.subnet] + networks + s.basic_subnets):
            error("loopback-address overlaps with tunnel-subnet, basic-subnet or tenant-mapping", "loopback-address")
        if s["passkey"] and not s["web-url"] and is_address(s["endpoint"]):
            error("passkeys need a name, so endpoint cannot be an address without web-url", "passkey")
    return {"errors": errors, "warnings": []}


def is_address(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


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
            changed = generate_pillar({"config": from_xml(ElementTree.parse(str(args.path)).getroot())})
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
    os.environ.setdefault("RES_OPTIONS", "timeout:2 attempts:2")  # a commit waits for DNS
    sys.exit(main())
