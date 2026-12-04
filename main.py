from log_parser import LogParser
from cli import parse_args

if __name__ == "__main__":
    args = parse_args()

    log_file_path = args.log_file

    log_parser = LogParser()
    log_parser.parse_logs(log_file_path)

    logs = log_parser.get_logs()
    invalid_lines = log_parser.get_invalid_lines()

    print(f"Parsed {len(logs)} logs")
    print(f"Invalid lines: {len(invalid_lines)}")

    for i in range(10):
        print("=" * 10)
        print(f"Log {i+1}: {logs[i]}")
        print("=" * 10)