"""Tests for reason_checker.py.

Run:  python3 test_reason_checker.py
The last test also uses the sample logs in test_data/ when they are there.
"""

import os
from datetime import datetime, timedelta

from models import Log, HTTPMethod
from reason_checker import get_reasons, is_sensitive, path_parts


def make_log(path, status, method="GET", ip="203.0.113.7", minute=0):
    return Log(
        ip=ip,
        timestamp=datetime(2026, 11, 2, 10, 0) + timedelta(minutes=minute),
        method=HTTPMethod(method),
        path=path,
        status=status,
        size=100,
        referer=None,
        user_agent="test",
    )


def test_path_parts():
    assert path_parts("/WP-Admin/index.php?x=1") == ["wp-admin", "index.php"]
    assert path_parts("/") == []


def test_sensitive_paths():
    for path in ["/admin", "/admin/users", "/login", "/wp-admin/", "/wp-login.php",
                 "/phpmyadmin/", "/.env", "/backup.zip", "/config.php.bak",
                 "/db.sql.bak", "/ADMIN", "/login?next=/home"]:
        assert is_sensitive(path), path


def test_normal_paths():
    for path in ["/", "/about", "/css/site.css", "/images/metrics.png",
                 "/themes/backup", "/page/backup", "/badmin", "/administration"]:
        assert not is_sensitive(path), path


def test_brute_force():
    requests = [make_log("/login", 401, "POST", minute=m) for m in range(12)]
    reasons = get_reasons(requests)
    assert reasons[0] == "12 failed requests (401 x12)"
    assert "login brute-force: 12 failed attempts on /login" in reasons
    assert not any(r.startswith("path scanning") for r in reasons)


def test_scanning_with_sensitive_paths():
    paths = ["/a", "/b", "/c", "/.env", "/wp-admin/", "/d", "/e", "/f", "/g", "/h"]
    requests = [make_log(p, 404 if i % 2 else 403, minute=i) for i, p in enumerate(paths)]
    reasons = get_reasons(requests)
    assert reasons[0] == "10 failed requests (403 x5, 404 x5)"
    assert "path scanning: 10 different paths failed" in reasons
    assert "sensitive paths: /.env, /wp-admin/" in reasons


def test_successful_requests_are_not_failures():
    requests = [make_log("/about", 200), make_log("/admin", 200)]
    reasons = get_reasons(requests)
    assert reasons == ["sensitive paths: /admin"]


def test_empty_group():
    assert get_reasons([]) == []


def test_sample_logs():
    """Every failed request of the known attacker IPs gets sensible reasons."""
    sample = "test_data/access_sample.log"
    if not os.path.exists(sample):
        print("  (skipped: no test_data/access_sample.log)")
        return
    from log_parser import LogParser
    parser = LogParser()
    parser.parse_logs(sample)
    logs = parser.get_logs()

    brute = [l for l in logs if l.ip == "192.0.2.10" and l.status >= 400]
    assert any(r.startswith("login brute-force") for r in get_reasons(brute))

    scan = [l for l in logs if l.ip == "192.0.2.159" and l.status >= 400]
    reasons = get_reasons(scan)
    assert any(r.startswith("path scanning") for r in reasons)
    assert any("/config.php.bak" in r for r in reasons)


if __name__ == "__main__":
    tests = [value for name, value in list(globals().items()) if name.startswith("test_")]
    for test in tests:
        test()
        print(f"ok  {test.__name__}")
    print(f"{len(tests)} tests passed")
