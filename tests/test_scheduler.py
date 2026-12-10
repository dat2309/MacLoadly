import sys
from pathlib import Path
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from scheduler import eligible


class SchedulerTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 10, 3, tzinfo=timezone.utc)
        self.entry = {"udid": "1234-abcd", "enabled": True,
                      "last_success": (self.now - timedelta(days=1)).isoformat(),
                      "expires_at": (self.now + timedelta(days=6)).isoformat()}

    def test_only_matching_connected_device(self):
        self.assertTrue(eligible(self.entry, ["1234ABCD"], self.now))
        self.assertFalse(eligible(self.entry, ["other"], self.now))
        self.assertFalse(eligible(self.entry, [], self.now, force=True))

    def test_one_success_per_24_hours(self):
        self.entry["last_success"] = (self.now - timedelta(hours=23)).isoformat()
        self.assertFalse(eligible(self.entry, ["1234-abcd"], self.now))
        self.assertTrue(eligible(self.entry, ["1234-abcd"], self.now, force=True))

    def test_expiring_profile_overrides_daily_interval(self):
        self.entry["last_success"] = self.now.isoformat()
        self.entry["expires_at"] = (self.now + timedelta(hours=3)).isoformat()
        self.assertTrue(eligible(self.entry, ["1234-abcd"], self.now))

    def test_backoff_prevents_hammering_apple(self):
        self.entry["retry_after"] = (self.now + timedelta(minutes=5)).isoformat()
        self.assertFalse(eligible(self.entry, ["1234-abcd"], self.now))
        self.assertTrue(eligible(self.entry, ["1234-abcd"], self.now + timedelta(minutes=5)))

    def test_disabled_app_only_refreshes_manually(self):
        self.entry["enabled"] = False
        self.assertFalse(eligible(self.entry, ["1234-abcd"], self.now))
        self.assertTrue(eligible(self.entry, ["1234-abcd"], self.now, force=True))

    def test_unknown_expiry_requires_check(self):
        self.entry["expires_at"] = None
        self.entry["last_success"] = self.now.isoformat()
        self.assertTrue(eligible(self.entry, ["1234-abcd"], self.now))


if __name__ == "__main__":
    unittest.main()
