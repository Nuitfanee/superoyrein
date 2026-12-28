"""Compatibility entry for superlamzu.host.cfg."""
import sys

if __name__ == "__main__":
    from runpy import run_module
    run_module("superlamzu.host.cfg", run_name="__main__")
else:
    from .host import cfg
    sys.modules[__name__] = cfg
