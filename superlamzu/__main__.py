"""SuperOyrein command line for the PONG ZERO pair."""
import importlib
import sys


COMMANDS = {
    "build": ("superlamzu.builds.build", "build or verify the offline PONG ZERO pair"),
    "cfg": ("superlamzu.host.cfg", "configure PONG ZERO over USB or its paired receiver"),
    "ota": ("superlamzu.updates.ota", "check or apply a paired mouse update"),
}


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help", "help"):
        print("Usage: python -m superlamzu {build|cfg|ota} ...")
        for command, (_, description) in COMMANDS.items():
            print(f"  {command:<6}{description}")
        return 0
    command, *rest = args
    if command not in COMMANDS:
        print(f"unknown command {command!r}; choose build, cfg or ota", file=sys.stderr)
        return 2
    return importlib.import_module(COMMANDS[command][0]).main(rest)


if __name__ == "__main__":
    raise SystemExit(main())
