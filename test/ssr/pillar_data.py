"""Stands in for the module of the SSR that reads the data of a plugin."""

import salt.exceptions
import yaml


def get(name):
    text = __salt__["cp.get_file_str"]("salt://data/%s/%s.sls" % (name, __opts__["id"]), saltenv="plugins")
    if not text:
        raise salt.exceptions.CommandExecutionError("Could not load pillar-data file")
    return yaml.safe_load(text)
