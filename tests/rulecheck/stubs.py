"""Stand-ins so app/access.py and app/rulecheck.py import on the PC (no fastapi, no router)."""
import ast
import os
import re
import sys
import types
from unittest.mock import MagicMock


def real_core_function(app_dir, name):
    """One plain function copied from app/core.py (core itself needs fastapi)."""
    path = os.path.join(app_dir, "core.py")
    tree = ast.parse(open(path, encoding="utf-8").read())
    node = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name)
    space = {"re": re}
    exec(compile(ast.Module(body=[node], type_ignores=[]), path, "exec"), space)
    return space[name]


class Stub(types.ModuleType):
    def __getattr__(self, name):
        if name.startswith("__"):
            raise AttributeError(name)
        v = MagicMock(name=f"{self.__name__}.{name}")
        setattr(self, name, v)
        return v


def install(app_dir):
    for n in ("fastapi", "fastapi.responses", "core", "router", "flows", "listcheck"):
        sys.modules[n] = Stub(n)
    core = sys.modules["core"]
    core.state = {}
    core.msp = {"lists": {}}
    core.INTERFACE_METADATA = {}
    core.router_macs = lambda: set()
    core.natural_key = real_core_function(app_dir, "natural_key")
    sys.modules["router"].feature_settings = {}
    sys.path.insert(0, app_dir)
