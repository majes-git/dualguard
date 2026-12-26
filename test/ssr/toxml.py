"""Converts a configuration in JSON on stdin to the XML that the conductor passes to generate_pillar."""

import json
import sys
from xml.sax.saxutils import escape

BASE = "http://128technology.com/t128"
SPACES = {
    "config": BASE, "authority": BASE + "/config/authority-config",
    "node": BASE + "/config/system-config", "dualguard": BASE + "/plugins/dualguard",
}


def convert(name, value, space):
    space = SPACES.get(name, space)
    if isinstance(value, list):
        return "".join(convert(name, v, space) for v in value)
    if value is None:
        return ""
    if isinstance(value, dict):
        text = "".join(convert(k, v, space) for k, v in value.items())
    else:
        text = escape(str(value).lower() if isinstance(value, bool) else str(value))
    return '<%s xmlns="%s">%s</%s>' % (name, space, text, name)


print(convert("config", json.load(sys.stdin)["config"], BASE))
