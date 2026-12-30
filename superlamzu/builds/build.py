"""Build or verify the matched PONG ZERO mouse and receiver offline."""
import argparse
import json

from superlamzu.targets.firmware_catalog import VERSIONS, WORKSPACE
from . import pong_zero
from .releases import SUPER_VERSION, latest_dir


def main(argv=None):
    model = pong_zero.MODEL
    parser = argparse.ArgumentParser(prog="python -m superlamzu build", description=__doc__)
    parser.add_argument("--model", choices=(model,), default=model)
    parser.add_argument("--variant", choices=(pong_zero.VARIANT,))
    parser.add_argument("--verify", action="store_true", help="check existing artifacts by rebuilding and replaying them")
    parser.add_argument("--list", action="store_true", help="show release or development output locations")
    export = parser.add_mutually_exclusive_group()
    export.add_argument("--candidate", choices=("mouse", "receiver_cpurad", "all"),
                        help="work on an isolated development export")
    export.add_argument("--factory-derived-base", action="store_true",
                        help="work on an unmodified factory baseline export")
    export.add_argument("--factory-version", choices=("00.00.04.00",),
                        help="build or verify the independent PONG ZERO pair for this factory baseline")
    args = parser.parse_args(argv)
    try:
        if args.factory_version:
            from . import pong_zero_0400

            operation = (pong_zero_0400.describe if args.list else
                         pong_zero_0400.verify if args.verify else pong_zero_0400.build)
            report = operation(WORKSPACE)
        elif args.candidate:
            operation = (pong_zero.describe_candidate if args.list else
                         pong_zero.verify_candidate if args.verify else pong_zero.build_candidate)
            report = operation(WORKSPACE, args.candidate)
        elif args.factory_derived_base:
            operation = (pong_zero.describe_base if args.list else
                         pong_zero.verify_base if args.verify else pong_zero.build_base)
            report = operation(WORKSPACE)
        elif args.list:
            report = dict(model=model, variant=pong_zero.VARIANT, super_version=SUPER_VERSION,
                          factory_version=VERSIONS[model],
                          latest=str(latest_dir(model, WORKSPACE)))
        else:
            operation = pong_zero.verify_latest if args.verify else pong_zero.build_latest
            result = operation(WORKSPACE)
            report = (result if args.verify else
                      dict(result="PASS", super_version=SUPER_VERSION, latest=result["latest"]))
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
