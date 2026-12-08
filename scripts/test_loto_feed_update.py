import datetime
import json
import os
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import loto_feed_update as feeds


class FeedRetentionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        self.now = datetime.datetime(2026, 12, 7, tzinfo=datetime.timezone.utc)

    def snapshot(self, name, sources=("epss",), age=60, valid=True):
        path = self.root / name
        path.mkdir()
        if valid:
            (path / "snapshot.json").write_text(json.dumps({"version": "1.0", "sources": {
                source: {"as_of": "2026-12-01"} for source in sources}}), encoding="utf-8")
        stamp = (self.now - datetime.timedelta(days=age)).timestamp()
        os.utime(path, (stamp, stamp))
        return path

    def test_candidate_selection_and_dry_run_do_not_delete(self):
        old = self.snapshot("snapshot-20260101T000000Z-aaaaaaaa", age=60)
        recent = self.snapshot("snapshot-20261201T000000Z-bbbbbbbb", age=6)
        result = feeds.purge(self.root, now=self.now)
        self.assertEqual(result["status"], "dry_run")
        self.assertEqual([item["path"] for item in result["candidates"]], [str(old)])
        self.assertTrue(old.exists())
        self.assertTrue(recent.exists())

    def test_deletion_requires_explicit_approval(self):
        old = self.snapshot("snapshot-20260101T000000Z-aaaaaaaa", age=60)
        self.snapshot("snapshot-20261201T000000Z-bbbbbbbb", age=6)
        feeds.purge(self.root, now=self.now, approve_delete=False)
        self.assertTrue(old.exists())
        result = feeds.purge(self.root, now=self.now, approve_delete=True)
        self.assertEqual(result["status"], "purged")
        self.assertFalse(old.exists())

    def test_latest_valid_snapshot_per_source_and_current_are_protected(self):
        old_epss = self.snapshot("snapshot-20260101T000000Z-aaaaaaaa", sources=("epss",), age=60)
        old_kev = self.snapshot("snapshot-20260101T000000Z-bbbbbbbb", sources=("kev",), age=100)
        latest_epss = self.snapshot("snapshot-20261201T000000Z-cccccccc", sources=("epss",), age=40)
        latest_kev = self.snapshot("snapshot-20261202T000000Z-dddddddd", sources=("kev",), age=100)
        result = feeds.purge(self.root, now=self.now)
        self.assertNotIn(str(old_epss), result["protected"])
        self.assertIn(str(latest_epss), result["protected"])
        self.assertIn(str(latest_kev), result["protected"])
        self.assertIn(str(latest_kev), result["protected"])
        self.assertEqual({item["path"] for item in result["candidates"]}, {str(old_epss), str(old_kev)})

    def test_malformed_and_unsafe_snapshot_input_is_refused(self):
        malformed = self.root / "snapshot-20260101T000000Z-aaaaaaaa"
        malformed.mkdir()
        (malformed / "snapshot.json").write_text("{not json", encoding="utf-8")
        unsafe = self.root / "snapshot-not-a-valid-name"
        unsafe.mkdir()
        with self.assertRaisesRegex(ValueError, "malformado"):
            feeds.purge(self.root, now=self.now)


if __name__ == "__main__":
    unittest.main()
