"""Tests of ssr/conductor/plugin.py: python3 test/ssr/plugin_test.py"""

import copy
import importlib.util
import pathlib
import unittest

path = pathlib.Path(__file__).parents[2] / "ssr/conductor/plugin.py"
spec = importlib.util.spec_from_file_location("plugin", str(path))
plugin = importlib.util.module_from_spec(spec)
spec.loader.exec_module(plugin)

SECTION = {
    "endpoint": "vpn.example.com", "service-address": ["203.0.113.10/32"], "address": ["10.0.0.1/24"],
    "tenant-prefixes": [{"tenant": "vpn", "source-address": ["10.0.0.0/24"]}],
}


def config(nodes=("node1",), **changes):
    section = copy.deepcopy(SECTION)
    section.update({k.replace("_", "-"): v for k, v in changes.items()})
    return {"config": {"authority": {"router": [
        {"name": "other"},
        {"name": "r1", "node": [{"name": n} for n in nodes], "dualguard": section},
    ]}}}


class PluginTest(unittest.TestCase):
    def problems(self, *args, **changes):
        result = plugin.validate(config(*args, **changes))
        return [p["path"].split("/dualguard/")[1] for p in result["errors"]]

    def test_validate(self):
        self.assertEqual(self.problems(), [])
        self.assertEqual(self.problems(("a", "b")), ["node-name"])
        self.assertEqual(self.problems(("a", "b"), node_name="b"), [])
        self.assertEqual(self.problems(role="standby"), ["sync-from"])
        self.assertEqual(self.problems(sync_from="https://vpn2.example.com:8444"), ["api-port"])
        self.assertEqual(self.problems(login_port=51820), ["login-port"])
        access = [{"source": "admin"}]
        self.assertEqual(self.problems(api_port=443, management_access=access), [])
        self.assertEqual(self.problems(api_port=443, tls_fallback=True, management_access=access), ["api-port"])
        self.assertEqual(self.problems(api_port=8444, ui_port=8444, management_access=access), ["ui-port"])
        self.assertEqual(self.problems(ui_port=8445), ["management-access"])
        self.assertEqual(self.problems(address=["10.0.0.1/24", "10.1.0.1/24"]), ["address", ])
        self.assertEqual(self.problems(address=["10.1.0.1/24", "fd00::1/64"]), ["tenant-prefixes/vpn"])
        self.assertEqual(self.problems(loopback_address="169.254.1.1/32"), ["loopback-address"])
        self.assertEqual(self.problems(enabled=False, login_port=51820), [])
        self.assertEqual(len(plugin.validate(config(tenant_prefixes=[]))["warnings"]), 1)

    def test_generate(self):
        operations = plugin.generate_config(config())
        self.assertEqual([o["path"] for o in operations], [
            "config/authority/router/r1/node/node1/device-interface/dualguard",
            "config/authority/service/dualguard-r1",
            "config/authority/router/r1/service-route/dualguard-r1",
        ])
        interface = operations[0]["value"]["network-interface"][0]
        self.assertEqual(interface["address"][0], {"ip-address": "169.254.141.5", "prefix-length": 30, "gateway": "169.254.141.6"})
        self.assertEqual(interface["tenant-prefixes"], SECTION["tenant-prefixes"])
        self.assertEqual([t["protocol"] for t in operations[1]["value"]["transport"]], ["udp"])
        self.assertEqual(operations[2]["value"]["nat-target"], "169.254.141.6")

        operations = plugin.generate_config(config(
            tls_fallback="true", api_port=8444, ui_port=8445, management_access=[{"source": "admin", "permission": "allow"}],
            loopback_address="169.254.9.0/31"))
        self.assertEqual(operations[0]["value"]["network-interface"][0]["address"][0]["ip-address"], "169.254.9.0")
        self.assertEqual(operations[1]["value"]["transport"][1]["port-range"], [{"start-port": 443, "end-port": 443}])
        management = operations[3]["value"]
        self.assertEqual((management["name"], management["scope"]), ("dualguard-r1-management", "private"))
        self.assertEqual([p["start-port"] for p in management["transport"][0]["port-range"]], [8444, 8445])

        self.assertEqual(plugin.generate_config(config(enabled=False)), [])
        self.assertEqual(plugin.generate_config(config(("a", "b"))), [])
        self.assertEqual(plugin.generate_config({"config": {"authority": {}}}), [])

    def test_settings(self):
        server = plugin.server_settings(plugin.Settings(dict(SECTION, issuer="A\nPostUp = x", route=["10.0.0.0/8"])))
        self.assertEqual(server["Issuer"], "A PostUp = x")
        self.assertEqual((server["Port"], server["Routes"], server["SessionLifetime"]), ("51820", "10.0.0.0/8", "12h"))
        self.assertNotIn("APIListen", server)


if __name__ == "__main__":
    unittest.main()
