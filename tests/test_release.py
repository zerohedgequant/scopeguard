"""Release guards: versions agree, and alerts only go to https webhooks."""
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from scopeguard import __version__, alerts
from scopeguard.app import create_app

ROOT = Path(__file__).resolve().parents[1]


def test_versions_consistent():
    r = subprocess.run([sys.executable, str(ROOT / "scripts/check_version.py")], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout


def test_tag_mismatch_fails():
    r = subprocess.run([sys.executable, str(ROOT / "scripts/check_version.py"), "v999.0.0"],
                       capture_output=True, text=True)
    assert r.returncode == 1


def test_health_reports_package_version():
    assert create_app("sqlite://", sweep_seconds=0).version == __version__


def test_slack_webhook_must_be_https():
    with mock.patch("urllib.request.urlopen") as op:
        alerts.post_slack(SimpleNamespace(slack_webhook="file:///etc/passwd"), {"text": "x"})
        alerts.post_slack(SimpleNamespace(slack_webhook="http://hooks.example/x"), {"text": "x"})
        assert op.call_count == 0
        alerts.post_slack(SimpleNamespace(slack_webhook="https://hooks.slack.com/services/x"), {"text": "x"})
        assert op.call_count == 1
