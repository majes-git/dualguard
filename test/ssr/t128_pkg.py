"""Stands in for the state of the SSR that installs packages. Everything is installed here."""


def installed(name, **kwargs):
    return {"name": name, "changes": {}, "result": True, "comment": ""}
