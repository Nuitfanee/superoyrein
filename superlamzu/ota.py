"""Compatibility entry for superlamzu.updates.ota."""
import sys

if __name__ == "__main__":
    from runpy import run_module
    run_module("superlamzu.updates.ota", run_name="__main__")
else:
    from .updates import ota
    sys.modules[__name__] = ota
