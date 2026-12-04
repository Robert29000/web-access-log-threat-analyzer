"""Reason checker: explains WHY a group of requests looks suspicious.

The detector decides WHO is flagged (10+ failed requests from one IP
in a sliding window). This module only explains the flagged group:
it never flags anything by itself, so a single visit to /admin by a
normal user never reaches it.

Main function:
    get_reasons(requests) -> list[str]
"""

from collections import Counter

from models import Log


# Path parts that attackers probe for. A path is sensitive when one of
# its parts (between the slashes) is exactly one of these names, so
# "/admin/users" matches but "/badmin" or "/page/administration" do not.
SENSITIVE_NAMES = {
    "admin",
    "administrator",
    "login",
    "wp-admin",
    "wp-login.php",
    "phpmyadmin",
    ".env",
    ".git",
    ".htaccess",
    "server-status",
}

# Backup and dump files: the last part of the path ends like this.
# "/backup.zip" and "/db.sql.bak" match; the folder "/themes/backup" does not.
BACKUP_ENDINGS = (
    ".bak",
    ".old",
    ".orig",
    ".backup",
    ".swp",
    "~",
    ".sql",
    ".zip",
    ".tar",
    ".tar.gz",
    ".tgz",
    ".gz",
    ".rar",
    ".7z",
)

# Names of login pages, for the brute-force reason.
LOGIN_NAMES = {"login", "signin", "wp-login.php"}

# Thresholds for the extra reasons (the detector's 10-in-10-minutes rule
# is separate and lives in the detector).
BRUTE_FORCE_MIN_FAILS = 5    # failed requests to login pages
SCANNING_MIN_PATHS = 5       # different paths that failed


def is_failed(log: Log) -> bool:
    """A request failed when the server answered 4xx or 5xx."""
    return 400 <= log.status <= 599


def path_parts(path: str) -> list[str]:
    """'/WP-Admin/index.php?x=1' -> ['wp-admin', 'index.php']"""
    clean = path.split("?", 1)[0].split("#", 1)[0].lower()
    return [part for part in clean.split("/") if part]


def is_sensitive(path: str) -> bool:
    """True if the path is a place attackers usually probe."""
    parts = path_parts(path)
    if not parts:
        return False
    if any(part in SENSITIVE_NAMES for part in parts):
        return True
    return parts[-1].endswith(BACKUP_ENDINGS)


def is_login(path: str) -> bool:
    parts = path_parts(path)
    return bool(parts) and parts[-1] in LOGIN_NAMES


def format_status_counts(logs: list[Log]) -> str:
    """'403 x10, 404 x7' - the most common status first."""
    counts = Counter(log.status for log in logs)
    return ", ".join(f"{status} x{count}" for status, count in counts.most_common())


def find_sensitive_paths(requests: list[Log]) -> list[str]:
    """Sensitive paths in the group, each once, in the order they came."""
    found = []
    for log in requests:
        if is_sensitive(log.path) and log.path not in found:
            found.append(log.path)
    return found


def get_reasons(requests: list[Log]) -> list[str]:
    """Readable reasons for one flagged group of requests (one incident).

    Example result:
        ["17 failed requests (403 x10, 404 x7)",
         "path scanning: 17 different paths failed",
         "sensitive paths: /.env, /wp-admin/"]
    """
    failed = [log for log in requests if is_failed(log)]
    reasons = []

    if failed:
        reasons.append(f"{len(failed)} failed requests ({format_status_counts(failed)})")

    failed_logins = [log for log in failed if is_login(log.path)]
    login_paths = sorted({log.path for log in failed_logins})
    brute_force = len(failed_logins) >= BRUTE_FORCE_MIN_FAILS
    if brute_force:
        reasons.append(
            f"login brute-force: {len(failed_logins)} failed attempts on {', '.join(login_paths)}"
        )

    failed_paths = {log.path for log in failed}
    if len(failed_paths) >= SCANNING_MIN_PATHS:
        reasons.append(f"path scanning: {len(failed_paths)} different paths failed")

    sensitive = find_sensitive_paths(requests)
    if brute_force:
        # The login pages are already named in the brute-force reason.
        sensitive = [path for path in sensitive if path not in login_paths]
    if sensitive:
        reasons.append(f"sensitive paths: {', '.join(sensitive)}")

    return reasons
