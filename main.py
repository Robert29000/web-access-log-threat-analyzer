from log_parser import LogParser
from cli import parse_args
from failed_request_detector import detect

if __name__ == "__main__":
    args = parse_args()

    log_file_path = args.log_file

    log_parser = LogParser()
    log_parser.parse_logs(log_file_path)

    logs = log_parser.get_logs()
    invalid_lines = log_parser.get_invalid_lines()

    print(f"Parsed {len(logs)} logs")
    print(f"Invalid lines: {len(invalid_lines)}")

    incidents = detect(logs, args.window)

    print(f"Detected {len(incidents)} incidents")
    
    for incident in incidents:
        print(f"Incident: {incident}")