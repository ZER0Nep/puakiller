"""Offline GitHub fixtures for exact-merge rule approvals."""
import unittest
from unittest.mock import Mock, patch

from reviews import approved_by_owner


HEAD, TIP, BLOB = "1" * 40, "2" * 40, "3" * 40
OWNER = 42


class Reviews(unittest.TestCase):
    def setUp(self):
        self.repo = {"id": 1265912267, "full_name": "TOTH-INC/puakiller"}
        self.pr = {
            "number": 7, "state": "closed", "merged": True, "merge_commit_sha": HEAD,
            "base": {"ref": "main", "repo": self.repo}, "head": {"sha": TIP, "repo": None},
            "changed_files": 2, "merged_at": "2026-01-02T03:04:05Z",
            "user": {"id": OWNER}, "labels": [{"name": "approved"}],
        }
        self.review = {"user": {"id": OWNER}, "state": "APPROVED", "commit_id": TIP,
                       "submitted_at": "2026-01-02T03:04:00Z", "body": None}
        self.file = {"filename": "library/entries/app-one.json", "sha": BLOB, "status": "added"}
        self.files = [self.file, dict(self.file, filename="library/entries/other.json")]
        self.changed = {"app-one": BLOB, "absent": BLOB}
        self.routes = {
            f"commits/{HEAD}/pulls?per_page=100&page=1": [self.pr],
            "pulls/7": self.pr,
            "pulls/7/reviews?per_page=100&page=1": [self.review],
            "pulls/7/files?per_page=100&page=1": self.files,
        }

    def check(self, **args):
        defaults = dict(api=self.routes.__getitem__, head=HEAD, changed=self.changed, owner_id=OWNER)
        return approved_by_owner(**(defaults | args))

    def test_exact_intersection_including_forks(self):
        self.assertEqual(self.check(), {"app-one"})
        self.file["status"] = "modified"
        self.changed["other"] = BLOB
        self.assertEqual(self.check(), {"app-one", "other"})

    def test_wrong_merge_or_base(self):
        for obj, change in [(self.pr, {"merged": False}), (self.pr, {"merge_commit_sha": TIP}),
                            (self.pr["base"], {"ref": "other"}), (self.repo, {"id": 123}),
                            (self.repo, {"full_name": "other/puakiller"})]:
            with self.subTest(change=change), patch.dict(obj, change):
                self.assertEqual(self.check(), set())
        self.routes[f"commits/{HEAD}/pulls?per_page=100&page=1"] = [self.pr, self.pr]
        self.assertEqual(self.check(), set())

    def test_owner_approval_required_at_reviewed_tip_before_merge(self):
        for change in ({"user": {"id": 3, "login": "ZER0Nep"}}, {"user": {"id": str(OWNER)}},
                       {"commit_id": HEAD}, {"submitted_at": "2026-01-02T03:04:06Z"},
                       {"state": "DISMISSED"}, {"state": "COMMENTED"}):
            with self.subTest(change=change), patch.dict(self.review, change):
                self.assertEqual(self.check(), set())
        self.routes["pulls/7/reviews?per_page=100&page=1"] = []
        self.assertEqual(self.check(), set())

    def test_later_decision_on_next_page(self):
        comment = dict(self.review, state="COMMENTED")
        self.routes["pulls/7/reviews?per_page=100&page=1"] = [self.review] + [comment] * 99
        for state in ("CHANGES_REQUESTED", "DISMISSED", "APPROVED"):
            self.routes["pulls/7/reviews?per_page=100&page=2"] = [dict(comment, state=state, commit_id=HEAD)]
            self.assertEqual(self.check(), set())
        self.routes["pulls/7/reviews?per_page=100&page=2"] = [comment]
        self.assertEqual(self.check(), {"app-one"})

    def test_blob_status_and_path(self):
        for change in ({"sha": TIP}, {"status": "removed"}, {"status": "renamed"},
                       {"filename": "app-one.json"}, {"filename": "library/entries/APP-one.json"}):
            with self.subTest(change=change), patch.dict(self.file, change):
                self.assertEqual(self.check(), set())
        self.files.pop()
        self.assertEqual(self.check(), set())

    def test_recheck_tip_and_retry_errors(self):
        def api(path):
            if "/files?" in path:
                self.pr["head"]["sha"] = HEAD
            return self.routes[path]
        self.assertEqual(self.check(api=api), set())
        with self.assertRaises(TimeoutError):
            self.check(api=Mock(side_effect=TimeoutError))

    def test_invalid_inputs_make_no_requests(self):
        for args in ({"changed": {}}, {"changed": {"../rule": BLOB}}, {"changed": {"app-one": "bad"}},
                     {"owner_id": True}, {"owner_id": "42"}, {"head": "main"}):
            self.assertEqual(self.check(api=self.fail, **args), set())


if __name__ == "__main__":
    unittest.main()
