"""Check optional provider readiness without reading any user records."""

import argparse

from . import copilot


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--live",
        action="store_true",
        help="Make one potentially billable synthetic OpenAI request",
    )
    args = parser.parse_args(argv)
    if not copilot.configured():
        print("Provider disabled or missing key. Local explanations remain available.")
        return 2
    if not args.live:
        print("Provider settings present. No network request made.")
        return 0
    try:
        copilot.prioritize(
            [{"score": 10, "reasons": [{"code": "http"}], "facts": {}}], ["http"]
        )
    except (
        copilot.httpx.HTTPError,
        ValueError,
        LookupError,
        TypeError,
        AttributeError,
    ):
        print("Provider check failed. Check the key, model and network access.")
        return 1
    print("Provider returned an allowed action.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
