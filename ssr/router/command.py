#!/usr/bin/python3
"""Runs the commands of the plugin, which the SSR offers in its PCLI and GUI.

commands.yaml describes them. Each has a link to this file, and the name of the
link selects the command. The SSR passes the arguments as --NAME VALUE.
"""

import argparse
import os
import re
import subprocess
import sys

SERVER = "/usr/local/sbin/dualguard-server"

# The arguments, and the command line of the server.
COMMANDS = {
    "dualguard-check": ([], ["check"]),
    "dualguard-add": (["user-name", "address"], ["user", "add", "{user-name}", "--address", "{address}", "--show"]),
    "dualguard-add-basic": (["user-name", "address"], ["user", "add", "{user-name}", "--address", "{address}", "--basic", "--code", "--show"]),
    "dualguard-log": (["user-name"], ["user", "log", "{user-name}"]),
    "dualguard-kick": (["user-name"], ["kick", "{user-name}"]),
    "dualguard-disable": (["user-name"], ["user", "disable", "{user-name}"]),
    "dualguard-enable": (["user-name"], ["user", "enable", "{user-name}"]),
    "dualguard-2fa": (["user-name"], ["user", "biometrics", "{user-name}"]),
    "dualguard-2fa-remove": (["user-name", "key-id"], ["user", "biometrics", "{user-name}", "--remove", "{key-id}"]),
}


def main():
    name = os.path.basename(sys.argv[0])
    names, command = COMMANDS[name]
    parser = argparse.ArgumentParser(prog=name, allow_abbrev=False)
    for argument in names:
        parser.add_argument("--" + argument, required=True)
    values = {}
    for argument, value in zip(names, map(vars(parser.parse_args()).get, (n.replace("-", "_") for n in names))):
        value = value.strip().strip('"')  # the SSR may pass the quotes of the PCLI
        # Without this, a value could be an option of the server.
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.@+/=:,-]*", value):
            print("Failed: %s is not valid." % argument)
            return
        values["{%s}" % argument] = value

    result = subprocess.run([SERVER] + [values.get(part, part) for part in command],
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
    # The SSR may show an exit code other than 0 as an error of its own, without
    # this text. "check" lists its problems in the output.
    print(result.stdout, end="")
    if result.returncode and not (name == "dualguard-check" and result.stdout):
        print("Failed: " + result.stderr.replace("dualguard-server: ", "", 1).strip())
    elif result.stderr and not result.returncode:
        print(result.stderr.strip())


if __name__ == "__main__":
    os.environ["LC_ALL"] = "C.UTF-8"
    main()
