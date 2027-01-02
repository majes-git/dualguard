#!/usr/bin/python3
"""Shows the state of DualGuard in the PCLI and GUI of the SSR.

Without an option it prints JSON for "show device-interface". --summary and
--detail print CSV for "show plugins state".
"""

import argparse
import csv
import json
import os
import subprocess
import sys

SERVER = "/usr/local/sbin/dualguard-server"


def run(*command):
    return subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--summary", action="store_true")
    parser.add_argument("--detail", action="store_true")
    args, _ = parser.parse_known_args()  # the SSR also passes the addresses of the interface

    result = run(SERVER, "status", "--json")
    users = json.loads(result.stdout) if result.returncode == 0 else []
    if result.returncode == 0:
        status = "running"
    elif run("systemctl", "is-active", "dualguard-server").stdout.strip() in ("active", "activating"):
        status = "starting"  # or it waits for the other node
    else:
        status = "stopped"
    connected = [u for u in users if u["Connected"]]

    table = csv.writer(sys.stdout, lineterminator="\n")
    if args.summary:
        table.writerow(["Status", "Users", "Connected"])
        table.writerow([status, len(users), len(connected)])
    elif args.detail:
        table.writerow(["User", "Address", "Status", "Endpoint", "Received", "Sent", "Session Ends"])
        for u in users:
            if u["Connected"] or u["LoggedIn"]:
                # A session goes on without the client, for example while the computer sleeps.
                status = "connected" if u["Connected"] else "logged in"
                ends = "never" if u["WireGuard"] or u.get("Basic") else u["Expires"][:19].replace("T", " ")
                table.writerow([u["Name"], u["Address"], status, u["Endpoint"] or "-", u["Rx"], u["Tx"], ends])
            else:
                table.writerow([u["Name"], u["Address"], "disconnected", "-", "-", "-", "-"])
    else:
        print(json.dumps({"dualguard": {
            "status": status,
            "users": len(users),
            "connected users": {u["Name"]: {"address": u["Address"], "endpoint": u["Endpoint"]} for u in connected},
        }}))


if __name__ == "__main__":
    os.environ["LC_ALL"] = "C.UTF-8"
    main()
