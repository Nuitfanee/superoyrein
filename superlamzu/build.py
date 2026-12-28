"""Compatibility entry for superlamzu.builds.build."""
import sys

if __name__ == "__main__":
    from runpy import run_module
    run_module("superlamzu.builds.build", run_name="__main__")
else:
    from .builds import build
    sys.modules[__name__] = build
