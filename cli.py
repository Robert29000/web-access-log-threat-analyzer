
import argparse


def create_parser():
    parser = argparse.ArgumentParser(
        description="Analyze a web access log file."
    )

    parser.add_argument(
        "--log-file",
        required=True,
        help="Path to the access log file."
    )

    parser.add_argument(
        "--ip",
        help="Filter results by source IP address."
    )

    parser.add_argument(
        "--path",
        help="Filter results by requested URL path."
    )

    parser.add_argument(
        "--status",
        type=int,
        help="Filter results by HTTP status code."
    )

    parser.add_argument(
        "--window",
        type=int,
        default=10,
        help="Time window in minutes (default: 10)."
    )

    return parser


def parse_args():
    parser = create_parser()
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    print(args)

