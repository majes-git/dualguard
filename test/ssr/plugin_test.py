"""Tests of ssr/conductor/plugin.py: python3 test/ssr/plugin_test.py"""

import base64
import copy
import importlib.util
import json
import pathlib
import subprocess
import tempfile
import unittest

path = pathlib.Path(__file__).parents[2] / "ssr/conductor/plugin.py"
spec = importlib.util.spec_from_file_location("plugin", str(path))
plugin = importlib.util.module_from_spec(spec)
spec.loader.exec_module(plugin)

DNS = {"vpn.example.com": ["203.0.113.10"]}


def getaddrinfo(name, *_):
    if name not in DNS:
        raise plugin.socket.gaierror("Name or service not known")
    return [(2, 2, 17, "", (address, 0)) for address in DNS[name]]


plugin.socket.getaddrinfo = getaddrinfo

SECTION = {
    "endpoint": "vpn.example.com",
    "tunnel-subnet": "10.0.0.0/24", "tunnel-tenant": "vpn",
}
FABRIC = {"type": "fabric", "address": [{"ip-address": "172.16.1.1", "prefix-length": 24}]}


def config(nodes=("node0",), **changes):
    section = copy.deepcopy(SECTION)
    section.update({k.replace("_", "-"): v for k, v in changes.items()})
    return {"config": {"authority": {"router": [
        {"name": "other"},
        {"name": "r1", "node": [{"name": n, "asset-id": "asset-" + n} for n in nodes], "dualguard": section},
    ]}}}


def settings(**changes):
    return plugin.server_settings(plugin.Settings(config(**changes)["config"]["authority"]["router"][1]))


class PluginTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        plugin.ADDRESS_FILE = pathlib.Path(directory.name) / "addresses.json"
        plugin.endpoint_addresses.cache_clear()
        self.addCleanup(DNS.update, copy.deepcopy(DNS))
        self.addCleanup(DNS.clear)

    def addresses(self, **changes):
        """The addresses of the service in the next run of the plugin."""
        plugin.endpoint_addresses.cache_clear()
        return next((o["value"]["address"] for o in plugin.generate_config(config(**changes))
                     if "/service/" in o["path"]), None)

    def test_addresses(self):
        self.assertEqual(self.addresses(), ["203.0.113.10/32"])
        # The configuration of a version that needed service-address.
        self.assertEqual(self.addresses(service_address=["203.0.113.10/32"]), ["203.0.113.10/32"])
        self.assertEqual(self.addresses(service_address="203.0.113.0/24"), ["203.0.113.0/24"])
        self.assertEqual(self.addresses(service_address=["198.51.100.1/32"]), ["198.51.100.1/32", "203.0.113.10/32"])
        self.assertEqual(self.addresses(endpoint="198.51.100.7"), ["198.51.100.7/32"])
        self.assertEqual(self.addresses(endpoint="2001:db8::1", service_address="198.51.100.1/32"), ["198.51.100.1/32"])

        DNS["vpn.example.com"] = ["203.0.113.20", "203.0.113.3", "127.0.0.1", "203.0.113.20"]
        self.assertEqual(self.addresses(), ["203.0.113.3/32", "203.0.113.20/32"])
        DNS.clear()
        self.assertEqual(self.addresses(), ["203.0.113.3/32", "203.0.113.20/32"])  # from the last commit
        self.assertEqual(self.problems(), [])
        self.assertEqual(self.problems(endpoint="new.example.com"), ["endpoint"])
        self.assertIsNone(self.addresses(endpoint="new.example.com"))
        self.assertEqual(self.problems(endpoint="new.example.com", service_address="198.51.100.1/32"), [])
        self.assertEqual(self.problems(endpoint="2001:db8::1"), ["endpoint"])

    def problems(self, *args, **changes):
        result = plugin.validate(config(*args, **changes))
        return [p["path"].split("/dualguard/")[1] for p in result["errors"]]

    def test_validate(self):
        self.assertEqual(self.problems(), [])
        self.assertEqual(self.problems(("a", "b")), [])
        self.assertEqual(self.problems(("a", "b", "c")), ["enabled"])
        self.assertEqual(self.problems(login_port=51820), ["login-port"])
        self.assertEqual(self.problems(tunnel_subnet="10.0.0.0/31"), ["tunnel-subnet"])
        self.assertEqual(self.problems(tunnel_subnet="fd00::/64"), [])
        self.assertEqual(self.problems(loopback_address="169.254.1.1/32"), ["loopback-address"])
        self.assertEqual(self.problems(loopback_address="10.0.0.0/30"), ["loopback-address"])
        self.assertEqual(self.problems(passkey="true"), [])
        self.assertEqual(self.problems(passkey="true", endpoint="203.0.113.10"), ["passkey"])
        self.assertEqual(self.problems(
            passkey="true", endpoint="203.0.113.10", advanced={"web-url": "https://vpn.example.com"}), [])
        self.assertEqual(self.problems(enabled=False, login_port=51820), [])

    def test_tenants(self):
        def mapping(*pairs):
            return {"tenant-mapping": [{"subnet": s, "tenant": t} for s, t in pairs]}

        def prefixes(**changes):
            for nodes in ("node0",), ("node0", "node1"):
                interfaces = [o["value"]["network-interface"][0] for o in plugin.generate_config(config(nodes, **changes))
                              if "/device-interface/" in o["path"]]
                self.assertEqual(len(interfaces), len(nodes))
                self.assertEqual(interfaces[0]["tenant-prefixes"], interfaces[-1]["tenant-prefixes"])
            return {p["tenant"]: p["source-address"] for p in interfaces[0]["tenant-prefixes"]}

        # Networks of their own for the departments.
        two = mapping(("10.1.21.0/24", "sales"), ("10.1.22.0/24", "tech"), ("10.1.30.0/24", "sales"))
        manual = {"tunnel_subnet": "10.0.0.1/32", "tunnel_tenant": None, "advanced": two}
        self.assertEqual(prefixes(**manual), {"sales": ["10.1.21.0/24", "10.1.30.0/24"], "tech": ["10.1.22.0/24"]})
        self.assertEqual(self.problems(**manual), [])
        server = settings(**manual)
        self.assertEqual((server["Address"], server["Routes"]), ("10.0.0.1/32", "10.0.0.1/32"))
        self.assertEqual(prefixes(**dict(manual, tunnel_tenant="vpn"))["vpn"], ["10.0.0.1/32"])
        self.assertEqual(self.problems(tunnel_subnet="10.0.0.1/32"), ["advanced/tenant-mapping"])

        # Parts of tunnel-subnet. The tenants must not overlap.
        part = mapping(("10.0.0.128/25", "sales"), ("10.0.0.192/26", "tech"))
        self.assertEqual(prefixes(advanced=part), {
            "vpn": ["10.0.0.0/25"], "sales": ["10.0.0.128/26"], "tech": ["10.0.0.192/26"]})
        self.assertEqual(self.problems(advanced=part), [])
        self.assertEqual(self.problems(advanced=part, tunnel_tenant=None), [])
        self.assertEqual(prefixes(advanced=mapping(("10.0.0.0/24", "sales"))), {"sales": ["10.0.0.0/24"]})
        self.assertEqual(prefixes(advanced=mapping(("10.0.0.0/25", "sales"), ("10.0.0.128/25", "tech"))),
                         {"sales": ["10.0.0.0/25"], "tech": ["10.0.0.128/25"]})
        self.assertEqual(prefixes(advanced=mapping(("10.0.0.0/25", "vpn"))), {"vpn": ["10.0.0.0/24"]})
        self.assertEqual(settings(advanced=part)["Address"], "10.0.0.1/24")

        self.assertEqual(self.problems(tunnel_tenant=None), ["tunnel-tenant"])
        for bad in [("10.1.0.0/24", "a")], [("fd00::/64", "a")], [("10.0.0.0/25", "a"), ("10.0.0.1/25", "b")]:
            self.assertEqual(self.problems(advanced=mapping(*bad)), ["advanced/tenant-mapping"])
        self.assertEqual(self.problems(tunnel_subnet="10.0.0.1/32", advanced=mapping(("169.254.0.0/16", "a"))),
                         ["loopback-address"])

    def test_basic(self):
        def basic(tenant=True, **changes):
            return dict({"basic-subnet": ["10.5.0.0/24"]},
                        **({"tenant-mapping": [{"subnet": "10.5.0.0/24", "tenant": "phones"}]} if tenant else {}), **changes)

        self.assertEqual(self.problems(advanced=basic()), [])
        interface = plugin.generate_config(config(advanced=basic()))[0]["value"]["network-interface"][0]
        self.assertEqual(interface["tenant-prefixes"], [
            {"tenant": "phones", "source-address": ["10.5.0.0/24"]}, {"tenant": "vpn", "source-address": ["10.0.0.0/24"]}])
        self.assertEqual(self.problems(advanced=basic(False)), ["advanced/basic-subnet"])
        self.assertEqual(self.problems(advanced={"basic-subnet": "10.0.0.128/25"}), [])  # has the tenant of the others
        self.assertEqual(self.problems(advanced={"basic-subnet": "10.0.0.5/32"}), ["advanced/basic-subnet"])
        self.assertEqual(self.problems(advanced={"basic-subnet": "fd00::/64"}), ["advanced/basic-subnet"])
        self.assertEqual(self.problems(loopback_address="10.5.0.4/30", advanced=basic()), ["loopback-address"])

        server = settings(advanced=basic(**{"basic-route": ["10.20.0.0/24", "10.21.0.0/24"], "basic-dns-server": "10.20.0.53",
                                            "basic-dns-domain": "mail.example"}))
        self.assertEqual([server[k] for k in ("BasicAddress", "BasicRoutes", "BasicDNS", "BasicDNSDomains")],
                         ["10.5.0.0/24", "10.20.0.0/24, 10.21.0.0/24", "10.20.0.53", "mail.example"])
        self.assertFalse([k for k in settings() if k.startswith("Basic")])

    def test_interface_names(self):
        operations = plugin.generate_config(config(nodes=("node0", "node1")))
        devices = [o["value"] for o in operations if "/device-interface/" in o["path"]]
        self.assertEqual([(d["name"], d["network-namespace"], d["network-interface"][0]["name"]) for d in devices],
                         [("dualguard", "dualguard", "dualguard")] * 2)
        hops = [o["value"]["next-hop"][0] for o in operations if "/service-route/" in o["path"]]
        self.assertEqual([(h["node-name"], h["interface"]) for h in hops],
                         [("node0", "dualguard"), ("node1", "dualguard")])

    def test_generate(self):
        operations = plugin.generate_config(config())
        self.assertEqual([o["path"] for o in operations], [
            "config/authority/router/r1/node/node0/device-interface/dualguard",
            "config/authority/service/dualguard-r1",
            "config/authority/router/r1/service-route/dualguard-r1",
        ])
        interface = operations[0]["value"]["network-interface"][0]
        self.assertEqual(interface["address"][0], {"ip-address": "169.254.141.5", "prefix-length": 30, "gateway": "169.254.141.6"})
        self.assertEqual(interface["tenant-prefixes"], [{"tenant": "vpn", "source-address": ["10.0.0.0/24"]}])
        self.assertEqual([t["protocol"] for t in operations[1]["value"]["transport"]], ["udp"])
        self.assertEqual(operations[2]["value"]["nat-target"], "169.254.141.6")
        self.assertNotIn("enable-failover", operations[2]["value"])

        operations = plugin.generate_config(config(
            passkey="true", advanced={"api-access": ["admin", "tool"]}, loopback_address="169.254.9.0/31"))
        self.assertEqual(operations[0]["value"]["network-interface"][0]["address"][0]["ip-address"], "169.254.9.0")
        self.assertEqual(operations[1]["value"]["transport"][1]["port-range"], [{"start-port": 443, "end-port": 443}])
        api = operations[3]["value"]
        self.assertEqual((api["name"], api["scope"]), ("dualguard-r1-api", "private"))
        self.assertEqual([p["start-port"] for p in api["transport"][0]["port-range"]], [8444])
        self.assertEqual([p["source"] for p in api["access-policy"]], ["admin", "tool"])

        self.assertEqual(plugin.generate_config(config(enabled=False)), [])
        self.assertEqual(plugin.generate_config({"config": {"authority": {}}}), [])

    def test_two_nodes(self):
        operations = plugin.generate_config(config(("node1", "node0")))
        self.assertEqual([o["path"].rsplit("/r1/")[-1] for o in operations], [
            "node/node0/device-interface/dualguard", "node/node1/device-interface/dualguard",
            "config/authority/service/dualguard-r1",
            "service-route/dualguard-r1-node0", "service-route/dualguard-r1-node1",
        ])
        address = operations[1]["value"]["network-interface"][0]["address"][0]
        self.assertEqual((address["ip-address"], address["gateway"]), ("169.254.141.9", "169.254.141.10"))
        for i in 0, 1:
            interface, route = operations[i]["value"]["network-interface"][0], operations[i + 3]["value"]
            self.assertEqual(route["nat-target"], interface["address"][0]["gateway"])
            self.assertEqual(route["next-hop"], [{
                "node-name": "node%d" % i, "interface": interface["name"], "gateway-ip": route["nat-target"]}])
            self.assertTrue(route["enable-failover"])

    def test_settings(self):
        server = settings(advanced={"issuer": "A\nPostUp = x", "additional-route": "10.0.0.0/8"})
        self.assertEqual(server["Issuer"], "A PostUp = x")
        self.assertEqual((server["Port"], server["Address"], server["Routes"], server["SessionLifetime"]),
                         ("51820", "10.0.0.1/24", "10.0.0.0/24, 10.0.0.0/8", "12h"))
        self.assertEqual(server["APIListen"], ":8444")
        self.assertNotIn("WebURL", server)
        self.assertNotIn("ClientCommands", server)
        self.assertNotIn("ClientMetric", server)
        self.assertNotIn("Forbid2FA", server)
        self.assertNotIn("DNSDomains", server)
        server = settings(advanced={"dns-server": "10.0.0.53", "dns-domain": ["corp.example", "lan"]})
        self.assertEqual((server["DNS"], server["DNSDomains"]), ("10.0.0.53", "corp.example, lan"))
        server = settings(advanced={"forbidden-factor": ["touch-id", "passkey"]})
        self.assertEqual(server["Forbid2FA"], "touch_id, passkey")
        server = settings(advanced={"client-scripts": "true", "client-metric": "100"})
        self.assertEqual((server["ClientCommands"], server["ClientMetric"]), ("yes", "100"))
        self.assertEqual(settings(passkey=True)["WebURL"], "https://vpn.example.com")
        self.assertEqual(settings(passkey=True, advanced={"web-url": "https://a"})["WebURL"], "https://a")
        self.assertEqual(settings(tls_cert="/a", tls_key="/b")["WebTLS"], "/a /b")
        self.assertEqual(settings(tunnel_subnet="fd00:1::5/64")["Address"], "fd00:1::1/64")

    def test_pillar(self):
        with tempfile.TemporaryDirectory() as directory:
            plugin.DATA_DIR = pathlib.Path(directory)
            plugin.CERTIFICATE_DIR = plugin.DATA_DIR / "certificates"

            def pair(c, asset):
                plugin.generate_pillar(c)
                return json.loads((plugin.DATA_DIR / (asset + ".sls")).read_text()).get("pair")

            c = config(("node0", "node1"))
            self.assertEqual(plugin.generate_pillar(c), ["asset-node0", "asset-node1"])
            self.assertEqual(plugin.generate_pillar(c), [])
            c["config"]["authority"]["router"][1]["node"][1]["device-interface"] = [
                {"name": "lan", "network-interface": [dict(FABRIC, address=[{"ip-address": "10.9.9.9"}])]},
                {"name": "ha", "forwarding": "false", "network-interface": [FABRIC]},
            ]
            self.assertEqual(pair(c, "asset-node0"), [
                {"node": "node0", "address": None}, {"node": "node1", "address": "172.16.1.1"}])
            self.assertEqual([p["node"] for p in pair(c, "asset-node1")], ["node1", "node0"])
            self.assertIsNone(pair(config(), "asset-node0"))

    def test_certificate(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            plugin.DATA_DIR, plugin.CERTIFICATE_DIR, plugin.MINION_DIRS = root / "data", root / "certificates", [root]

            def openssl(*args, data=None):
                return subprocess.run(("openssl",) + args, input=data, stdout=subprocess.PIPE, check=True).stdout

            def salt_key(node):
                openssl("genrsa", "-out", str(root / (node + ".pem")), "2048")
                public = openssl("rsa", "-in", str(root / (node + ".pem")), "-pubout")
                (root / ("asset-" + node)).write_bytes(public.strip())  # like Salt

            def data(node, nodes=("node0", "node1"), **changes):
                plugin.generate_pillar(config(nodes, **changes))
                return json.loads((plugin.DATA_DIR / ("asset-" + node + ".sls")).read_text()).get("certificate")

            def decrypt(node, c):
                return openssl("pkeyutl", "-decrypt", "-inkey", str(root / (node + ".pem")), "-pkeyopt", "rsa_padding_mode:oaep",
                               "-pkeyopt", "rsa_oaep_md:sha256", "-pkeyopt", "rsa_mgf1_md:sha256", data=base64.b64decode(c["key"]))

            salt_key("node0")
            self.assertIsNone(data("node1")["key"])
            first = data("node0")
            salt_key("node1")
            second = data("node1")
            self.assertEqual(data("node0"), first)  # a commit without changes
            self.assertEqual(plugin.generate_pillar(config(("node0", "node1"))), [])
            self.assertEqual(first["certificate"], second["certificate"])
            self.assertEqual(decrypt("node0", first), decrypt("node1", second))
            text = openssl("x509", "-noout", "-text", data=first["certificate"].encode()).decode()
            self.assertIn("DNS:vpn.example.com, IP Address:203.0.113.10", text)
            for path in plugin.DATA_DIR.iterdir():
                self.assertNotIn("PRIVATE KEY", path.read_text())
            self.assertEqual((plugin.CERTIFICATE_DIR / "r1.key").stat().st_mode & 0o777, 0o600)

            moved = data("node0", endpoint="198.51.100.1")
            self.assertNotEqual(moved["certificate"], first["certificate"])
            self.assertEqual(moved["key"], first["key"])  # the nodes know each other by it
            plugin.RENEW_DAYS = plugin.CERTIFICATE_DAYS + 1
            self.assertNotEqual(data("node0", endpoint="198.51.100.1")["certificate"], moved["certificate"])
            plugin.RENEW_DAYS = 365

            salt_key("node0")  # a replaced router
            self.assertEqual(decrypt("node0", data("node0")), decrypt("node1", second))

            path = root / "asset-node0"
            salt_key("node0")
            path.write_bytes(subprocess.run(["ssh-keygen", "-i", "-m", "PKCS8", "-f", str(path)],
                                            stdout=subprocess.PIPE, check=True).stdout.strip() + b" root@node0")  # like the SSR
            self.assertTrue(path.read_text().startswith("ssh-rsa "))
            self.assertEqual(decrypt("node0", data("node0")), decrypt("node1", second))
            path.write_text("something else")
            self.assertIn("unknown format", data("node0")["error"])
            salt_key("node0")

            (plugin.CERTIFICATE_DIR / "r1.key").unlink()
            replaced = data("node0")
            public = openssl("pkey", "-inform", "DER", "-pubout", data=decrypt("node0", replaced))
            self.assertEqual(public, openssl("x509", "-noout", "-pubkey", data=replaced["certificate"].encode()))

            directory, plugin.CERTIFICATE_DIR = plugin.CERTIFICATE_DIR, root / "asset-node0"  # not a directory
            self.assertIn("asset-node0", data("node0")["error"])
            plugin.CERTIFICATE_DIR = directory
            self.assertEqual(data("node0")["certificate"], replaced["certificate"])

            self.assertIsNone(data("node0", passkey="true"))
            self.assertIsNone(data("node0", tls_cert="/etc/tls/cert.pem", tls_key="/etc/tls/key.pem"))
            self.assertIsNotNone(data("node0", tls_cert=plugin.DEFAULTS["tls-cert"]))


class State(unittest.TestCase):
    def test_sessions_without_a_client(self):
        def user(name, **values):
            return {"Name": name, "Address": "10.0.0.2", "WireGuard": False, "LoggedIn": False, "Connected": False,
                    "Expires": "0001-01-01T00:00:00Z", "Endpoint": "", "Rx": 0, "Tx": 0, **values}
        ends = {"LoggedIn": True, "Expires": "2027-01-01T14:54:41Z"}
        users = [user("here", Connected=True, Endpoint="192.0.2.1:5", Rx=7, Tx=8, **ends), user("asleep", **ends), user("out"),
                 user("phone", WireGuard=True, Connected=True, Endpoint="192.0.2.1:6"), user("phone-off", WireGuard=True)]
        router = path.parent.parent / "router" / "state.py"
        with tempfile.TemporaryDirectory() as tmp:
            server = pathlib.Path(tmp, "server")
            server.write_text("#!/bin/sh\ncat <<'END'\n%s\nEND\n" % json.dumps(users))
            server.chmod(0o755)
            script = pathlib.Path(tmp, "state.py")
            script.write_text(router.read_text().replace("/usr/local/sbin/dualguard-server", str(server)))

            def show(*options):
                return subprocess.run(["python3", str(script), *options], stdout=subprocess.PIPE, check=True, universal_newlines=True).stdout
            self.assertEqual(show("--detail").splitlines()[1:], [
                "here,10.0.0.2,connected,192.0.2.1:5,7,8,2027-01-01 14:54:41",
                "asleep,10.0.0.2,logged in,-,0,0,2027-01-01 14:54:41",
                "out,10.0.0.2,disconnected,-,-,-,-",
                "phone,10.0.0.2,connected,192.0.2.1:6,0,0,never",
                "phone-off,10.0.0.2,disconnected,-,-,-,-",
            ])
            self.assertEqual(show("--summary").splitlines()[1], "running,5,2")
            self.assertEqual(set(json.loads(show())["dualguard"]["connected users"]), {"here", "phone"})


if __name__ == "__main__":
    unittest.main()
