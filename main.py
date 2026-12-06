from log_parser import LogParser
from cli import parse_args
from failed_request_detector import detect
from models import Incident, Log

def print_incidents(incidents: list[Incident], ip: str | None = None, status: int | None = None, path: str | None = None):
    shown = 0
    for index, incident in enumerate(incidents):
        if ip and incident.ip != ip:
            continue

        failed_with_filters = []
        for log in incident.requests:
            if log.is_failed():
                if status and log.status != status:
                    continue
                elif path and log.path != path:
                    continue
                failed_with_filters.append(log)
        
        if len(failed_with_filters) > 0:
            shown += 1
            print_incident(incident, failed_with_filters, index + 1)

    if shown == 0:
        print("No incidents match the filters")

def print_incident(incident: Incident, failed_requests_filtered: list[Log], index: int):
    print(f"Incident {index}: {incident.ip} from {incident.start_time} to {incident.end_time}")
    print("Reasons:")
    print('\n'.join(f"  - {reason}" for reason in incident.reasons))
    print("Failed requests:")
    print("\n".join(f"{log.raw_line}" for log in failed_requests_filtered))
    print()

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
    
    print("--------------------------------")
    print(f"Detected {len(incidents)} incidents")

    print_incidents(incidents, args.ip, args.status, args.path)
