"""Use ephemeral keys and an in-memory Git history. No network or service credentials."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import signing as s

NOW = 1_800_000_000
BASE, MERGE, HEAD, TIP = [c * 40 for c in "1234"]
TREE, EDIT = "5" * 40, "6" * 40
OLD, NEW, OTHER = [c * 40 for c in "abc"]
PDF = {"id": "pdf-prime", "label": "PDFPrime", "folders": ["PDFPrime"],
       "authenticode": {"filename": "PDFPrime.exe", "publisher": "MARKET FUSION INNOVATIONS LLC"},
       "source": "https://unit42.paloaltonetworks.com/tracking-tampered-chef-clusters/"}


def rule(name, digest="1"):
    entry = {"id": name, "label": name.title(), "folders": [name.title()],
             "names": [name.title()], "markers": ["Viewer.exe"],
             "source": "https://example.org/" + name}
    if digest:
        entry["hashes"] = [digest * 64]
    return entry


def catalog(*entries):
    return {"schema": 1, "entries": list(entries)}


def history(trees):
    def git(command, *args):
        if command == "fetch":
            return b""
        if command == "rev-list":
            return "\n".join(trees).encode()
        if command == "ls-tree":
            return b"".join(
                f"100644 blob {blob}\tlibrary/entries/{key}.json\0".encode()
                for key, blob in trees[args[-2]].items()
            )
        raise AssertionError((command, args))
    return git


def reviewed_merge(commit, changes, owner=83472500):
    pr = {"number": 7, "state": "closed", "merged": True, "merge_commit_sha": commit,
          "base": {"ref": "main", "repo": {"id": 1265912267, "full_name": "TOTH-INC/puakiller"}},
          "head": {"sha": TIP}, "merged_at": "2026-01-02T03:04:05Z",
          "changed_files": len(changes)}
    return {
        f"commits/{commit}/pulls": [pr],
        "pulls/7": pr,
        "pulls/7/reviews": [{"user": {"id": owner, "login": "ZER0Nep"},
                             "commit_id": TIP, "state": "APPROVED",
                             "submitted_at": "2026-01-02T03:03:00Z"}],
        "pulls/7/files": [{"filename": f"library/entries/{name}.json",
                            "sha": blob, "status": "modified"} for name, blob in changes.items()],
    }


class ApprovalGate(unittest.TestCase):
    def test_initial_acls_allow_only_exact_previously_approved_rules(self):
        old = catalog(rule("viewer"))
        updated = catalog(rule("viewer") | {"harden": ["Local/Viewer"]})
        last = {"catalog": old, "approved": ["viewer"]}
        raw = (s.compact(updated) + "\n").encode()
        with patch.object(s, "ACL_CATALOG", s.hashlib.sha256(raw).hexdigest()):
            self.assertEqual(s.initial_acls(last, raw), {"viewer"})
            for bad, data in [(last, raw.replace(b"Local/", b"Roaming/")),
                              (last | {"approved": []}, raw),
                              (last | {"catalog": catalog(rule("viewer", "2"))}, raw)]:
                with self.assertRaises(RuntimeError):
                    s.initial_acls(bad, data)


    def test_wps_inventory_never_enters_legacy_feeds_or_approvals(self):
        office = {"id":"wps-office", "label":"WPS Office (Kingsoft)",
                  "names":["WPS Office", "Kingsoft Office"], "source":"https://www.wps.com/about-us/"}
        full = catalog(rule("example"), office)
        for version in (s.FORMAT, s.FORMAT_V2):
            self.assertEqual(s.project(full, version), catalog(rule("example")))
        s.validate(full, {"example"}, s.FORMAT_V3)
        with self.assertRaises(RuntimeError):
            s.validate(full, {"wps-office"}, s.FORMAT_V3)
        office["hashes"] = ["a"*64]
        with self.assertRaises(RuntimeError):
            s.validate(full, set(), s.FORMAT_V3)

    def test_seed_only_exact_scopes(self):
        entry = rule("viewer")
        entry["hashFilename"] = "Viewer.exe"
        pinned = {k: entry[k] for k in ("id", "label", "folders", "hashes", "hashFilename", "source")}
        baseline = catalog(pinned)
        self.assertEqual(s.seed(catalog(entry, rule("other", "2")), baseline), {"viewer"})
        for field, value in (("id", "other"), ("label", "Other"), ("folders", ["Other"]),
                             ("hashes", ["2"*64]), ("hashes", []), ("hashFilename", "Other.exe"),
                             ("source", "https://example.org/other"), ("harden", ["Local/Viewer"])):
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                s.seed(catalog(entry | {field: value}), baseline)

    def test_latest_change_per_product_across_merges(self):
        # A reviewed merge changes two products. An unreviewed later push
        # changes one of them again. Unchanged approvals carry forward.
        trees = {HEAD: {"viewer": OTHER, "reader": NEW, "kept": OLD, "new": NEW},
                 MERGE: {"viewer": NEW, "reader": NEW, "kept": OLD},
                 BASE: {"viewer": OLD, "reader": OLD, "kept": OLD}}
        lib = catalog(rule("viewer"), rule("reader", "2"), rule("kept", "3"),
                      rule("new", "4"), rule("advisory", None))
        routes = reviewed_merge(MERGE, {"viewer": NEW, "reader": NEW})
        routes[f"commits/{HEAD}/pulls"] = []
        approved = s.reviewed(history(trees), lambda path: routes[path.split("?")[0]], "fixture",
                              BASE, HEAD, lib, {"viewer", "kept", "removed"})
        self.assertEqual(approved, {"reader", "kept"})

    def test_reviewer_identity_and_blob_are_both_required(self):
        trees = {HEAD: {"viewer": NEW}, BASE: {"viewer": OLD}}
        for owner, blob, expected in [(83472500, NEW, {"viewer"}), (42, NEW, set()),
                                      ("83472500", NEW, set()), (83472500, OLD, set())]:
            with self.subTest(owner=owner, blob=blob):
                routes = reviewed_merge(HEAD, {"viewer": blob}, owner)
                self.assertEqual(s.reviewed(history(trees), lambda path: routes[path.split("?")[0]],
                                            "fixture", BASE, HEAD, catalog(rule("viewer")), {"viewer"}),
                                 expected)

    def test_missing_history_never_carries_approval_or_guesses_source(self):
        git = history({HEAD: {"viewer": OLD}, MERGE: {"viewer": OLD}})
        self.assertEqual(s.reviewed(git, self.fail, "fixture", BASE, HEAD,
                                    catalog(rule("viewer")), {"viewer"}), set())
        with self.assertRaises(RuntimeError):
            s.reviewed(git, self.fail, "fixture", BASE, HEAD, catalog(rule("other")), set())


class SignedLedger(unittest.TestCase):
    def test_display_matches_are_v4_only_and_never_approved(self):
        fixed = rule("viewer")
        base = {"id":"demo", "label":"Demo", "source":"https://example.org/demo"}
        aliases = {**base, "names":["Demo"], "aliases":["Demo Plus"]}
        pattern = {**base, "id":"demo-two", "regex":"Demo [0-9]+", "exclude":["Demo 5"]}
        update = catalog(fixed, aliases, pattern)
        s.validate(update, ["viewer"], s.FORMAT_V4)
        for bad in [aliases | {"exclude":["Demo"]},pattern | {"exclude":[]},
                    pattern | {"exclude":["Demo 5","demo 5"]},pattern | {"names":["DEMO 5"]}]:
            with self.assertRaises(RuntimeError):
                s.validate(catalog(fixed, bad), ["viewer"], s.FORMAT_V4)
        for version in (s.FORMAT, s.FORMAT_V2, s.FORMAT_V3):
            older = s.project(update, version)
            self.assertEqual(older, catalog(fixed, {**base, "names":["Demo"]}))
            s.validate(older, ["viewer"], version)
            with self.assertRaises(RuntimeError):
                s.validate(update, ["viewer"], version)
        for entry in (aliases, pattern):
            with self.assertRaises(RuntimeError):
                s.validate(update, [entry["id"]], s.FORMAT_V4)
            for extra in ({"hashes":["0"*64]}, {"harden":["Local/Demo"]}, {"command":"x"}):
                with self.assertRaises(RuntimeError):
                    s.validate(catalog(fixed, entry | extra), ["viewer"], s.FORMAT_V4)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "ledger.json"
        self.key = Ed25519PrivateKey.generate()
        self.pub = self.key.public_key().public_bytes_raw().hex()
        self.cfg = {"catalog_key": self.pub, "baseline": TREE}
        self.state = {"head": BASE, "entries": TREE, "release": "2.1.1"}
        self.lib = catalog(rule("viewer"), rule("reader", "2"))
        self.envelope = s.encode(self.key, self.lib, {"viewer"}, 8, NOW)
        self.record = {"head": BASE, "entries": TREE, "envelope": self.envelope}
        self.path.write_text(json.dumps(self.record), encoding="utf-8")
        self.credential = self.enterContext(patch.object(s, "credential", return_value=self.key))
        if not hasattr(os, "O_DIRECTORY"):
            # The deployed publisher fsyncs its directory on Linux.
            self.enterContext(patch.object(s, "persist", lambda p, v: p.write_text(json.dumps(v))))

    def prepare(self, now, tree=TREE, lib=None, key=None):
        def git(command, *args):
            self.assertEqual((command, *args), ("show", HEAD + ":rust/catalog-key.hex"))
            return ((key or self.pub) + "\n").encode()
        raw = None if lib is None else (s.compact(lib) + "\n").encode()
        with patch.object(s.time, "time", return_value=now):
            return s.prepare(self.path, self.cfg, self.state, HEAD, tree, raw, git, self.fail, "fixture")

    def test_exact_payload_and_tamper(self):
        outer = json.loads(self.envelope)
        self.assertEqual(set(outer), {"payload", "signature"})
        self.assertRegex(outer["signature"], r"^[0-9a-f]{128}$")
        self.key.public_key().verify(bytes.fromhex(outer["signature"]), outer["payload"].encode())
        self.assertEqual(json.loads(outer["payload"]), {
            "format": "puakiller-library-v1", "sequence": 8, "issued": NOW,
            "expires": NOW + 30*86400, "catalog": self.lib, "approved": ["viewer"]})
        wrong = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
        with self.assertRaises(InvalidSignature):
            s.previous(self.path, wrong)
        for change in ({"payload": outer["payload"] + " "}, {"signature": "0"*128}):
            with self.subTest(change=list(change)), self.assertRaises(InvalidSignature):
                self.path.write_text(json.dumps(self.record | {"envelope": json.dumps(outer | change)}))
                self.prepare(NOW + 1)
        self.credential.assert_not_called()

    def test_missing_or_hashless_approval_rejected(self):
        for app in ("missing", "no-hash"):
            with self.subTest(app=app), self.assertRaises(RuntimeError):
                s.encode(self.key, catalog(rule("no-hash", None)), {app}, 9, NOW)

    def test_authenticode_is_eligible_for_detection_only(self):
        for rule_, approvals, version in (
                (PDF, set(), s.FORMAT), (PDF, {"pdf-prime"}, s.FORMAT_V2),
                (PDF | {"hashes": ["1"*64]}, set(), s.FORMAT_V2),
                (PDF | {"authenticode": None}, set(), s.FORMAT_V2),
                (PDF, {"pdf-prime"}, s.FORMAT_V3),
                (PDF | {"harden": ["Local/PDFPrime"]}, set(), s.FORMAT_V3)):
            with self.subTest(rule=rule_, approvals=approvals, version=version), self.assertRaises(RuntimeError):
                s.encode(self.key, catalog(rule_, rule("viewer")), approvals, 9, NOW, version)
        with self.assertRaises(RuntimeError):
            s.project(catalog(PDF), s.FORMAT)

    def test_hardening_requires_a_hash_in_v3(self):
        harden = {"harden": ["Local/Viewer"]}
        for entry, version in ((rule("viewer") | harden, s.FORMAT),
                               (rule("viewer") | harden, s.FORMAT_V2),
                               (rule("viewer", None) | harden, s.FORMAT_V3),
                               (rule("viewer") | {"harden": []}, s.FORMAT_V3),
                               (rule("viewer") | {"harden": "Local/Viewer"}, s.FORMAT_V3)):
            with self.subTest(entry=entry, version=version), self.assertRaises(RuntimeError):
                s.encode(self.key, catalog(entry), set(), 8, NOW, version)

    def test_refresh_clock_and_exact_replay(self):
        with self.assertRaises(RuntimeError):
            self.prepare(NOW - 301)
        self.assertEqual(s.REFRESH, 14*86400)
        raw, data, v2, v3, v4, v5, v6, v7, issued = self.prepare(NOW + s.REFRESH - 1)
        self.assertEqual((json.loads(raw), data, issued), (self.lib, self.envelope.encode(), NOW))
        self.assertEqual(v2, s.encode(self.key, self.lib, {"viewer"}, 8, NOW, s.FORMAT_V2).encode())
        self.assertEqual(v3, s.encode(self.key, self.lib, {"viewer"}, 8, NOW, s.FORMAT_V3).encode())
        self.assertEqual(v4, s.encode(self.key, self.lib, {"viewer"}, 8, NOW, s.FORMAT_V4).encode())
        self.assertEqual(self.prepare(NOW + s.REFRESH - 1), (raw, data, v2, v3, v4, v5, v6, v7, issued))
        self.credential.assert_called_once_with(self.pub)
        self.credential.reset_mock()
        _, renewed, renewed_v2, renewed_v3, renewed_v4, renewed_v5, renewed_v6, renewed_v7, issued = self.prepare(NOW + s.REFRESH)
        self.assertEqual(issued, NOW + s.REFRESH)
        self.assertNotEqual(data, renewed)
        record, payload = s.previous(self.path, self.pub)
        self.assertEqual((payload["sequence"], payload["approved"]), (9, ["viewer"]))
        self.assertEqual(payload["catalog"], self.lib)
        self.assertEqual(record["envelope"].encode(), renewed)
        self.assertEqual(record["envelope_v2"].encode(), renewed_v2)
        self.assertEqual(record["envelope_v3"].encode(), renewed_v3)
        self.assertEqual(self.prepare(issued + 5)[1:8], (renewed, renewed_v2, renewed_v3, renewed_v4, renewed_v5, renewed_v6, renewed_v7))
        self.credential.assert_called_once_with(self.pub)

    def test_v1_to_v3_preserves_existing_approvals_and_exact_retry(self):
        updated = catalog(PDF, *self.lib["entries"])
        before = {"viewer": OLD, "reader": OTHER}
        trees = history({HEAD: {**before, "pdf-prime": NEW}, BASE: before})
        def git(command, *args):
            if command == "show":
                self.assertEqual(args, (HEAD + ":rust/catalog-key.hex",))
                return self.pub.encode()
            return trees(command, *args)
        raw = (s.compact(updated) + "\n").encode()
        with patch.object(s.time, "time", return_value=NOW + 1):
            first = s.prepare(self.path, self.cfg, self.state, HEAD, EDIT, raw, git, self.fail, "fixture")
        self.assertEqual(first, (
            raw, s.encode(self.key, self.lib, {"viewer"}, 9, NOW + 1).encode(),
            s.encode(self.key, updated, {"viewer"}, 9, NOW + 1, s.FORMAT_V2).encode(),
            s.encode(self.key, updated, {"viewer"}, 9, NOW + 1, s.FORMAT_V3).encode(),
            s.encode(self.key, updated, {"viewer"}, 9, NOW + 1, s.FORMAT_V4).encode(),
            s.encode(self.key, updated, {"viewer"}, 9, NOW + 1, s.FORMAT_V5).encode(),
            s.encode(self.key, updated, {"viewer"}, 9, NOW + 1, s.FORMAT_V6).encode(),
            s.encode(self.key, updated, {"viewer"}, 9, NOW + 1, s.FORMAT_V7).encode(), NOW + 1))
        self.assertEqual(self.prepare(NOW + 60, EDIT, updated), first)
        self.credential.assert_called_once_with(self.pub)
        renewed = self.prepare(NOW + 1 + s.REFRESH, EDIT)
        self.assertEqual(renewed[0], raw)
        self.assertEqual(json.loads(json.loads(renewed[1])["payload"])["catalog"], self.lib)
        _, full = s.previous(self.path, self.pub)
        self.assertEqual((full["sequence"], full["catalog"], full["approved"]), (10, updated, ["viewer"]))

    def test_inconsistent_or_invalid_second_envelope_rejected(self):
        for v2, error in ((s.encode(self.key, self.lib, set(), 8, NOW, s.FORMAT_V2), RuntimeError),
                          (s.encode(self.key, self.lib, {"viewer"}, 9, NOW, s.FORMAT_V2), RuntimeError),
                          (s.encode(Ed25519PrivateKey.generate(), self.lib, {"viewer"}, 8,
                                    NOW, s.FORMAT_V2), InvalidSignature)):
            self.path.write_text(json.dumps(self.record | {"envelope_v2": v2}))
            with self.assertRaises(error):
                self.prepare(NOW + 1)
        self.path.write_text(json.dumps(self.record))
        self.state["signed_format"] = s.FORMAT_V2
        with self.assertRaises(RuntimeError):
            self.prepare(NOW + 1)
        self.credential.assert_not_called()

    def install_v2(self):
        full = catalog(PDF, *self.lib["entries"])
        self.state["signed_format"] = s.FORMAT_V2
        self.record["envelope_v2"] = s.encode(self.key, full, {"viewer"}, 8, NOW, s.FORMAT_V2)
        self.path.write_text(json.dumps(self.record))
        return full

    def test_v2_upgrade_reuses_both_feeds_and_rejects_downgrade(self):
        full = self.install_v2()
        files = self.prepare(NOW + 30)
        self.assertEqual((json.loads(files[0]), files[1], files[2], files[-1]), (
            full, self.envelope.encode(), self.record["envelope_v2"].encode(), NOW))
        self.assertEqual(files[3], s.encode(self.key, full, {"viewer"}, 8, NOW, s.FORMAT_V3).encode())
        self.assertEqual(self.prepare(NOW + 60), files)
        self.state["signed_format"] = s.FORMAT_V7
        complete = json.loads(self.path.read_bytes())
        for field in ("envelope", "envelope_v2", "envelope_v3", "envelope_v4", "envelope_v5","envelope_v6","envelope_v7"):
            self.path.write_text(json.dumps({k: v for k, v in complete.items() if k != field}))
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                self.prepare(NOW + 90)
        self.credential.assert_called_once_with(self.pub)

    def test_v4_alerts_never_approved_and_gated_rules_never_widen_on_legacy(self):
        alert = {"id":"example-alert", "label":"Example", "source":"https://example.org/alert",
                 "detect":{"defenderAnyOf":["PUA:Win32/Example"],"minEvents":1}}
        entry = rule("viewer") | {"removeIf":{"scope":"installer","bytes":68}}
        keep = rule("reader", "2")
        update = catalog(entry, keep) | {"detections":[alert]}
        self.assertFalse(s.same_scope(entry, rule("viewer")))
        for invalid in [update, update | {"detections":[alert | {"hashes":["c"*64]}]}]:
            with self.assertRaises(RuntimeError):
                s.validate(invalid, {"example-alert"}, s.FORMAT_V4)
        with self.assertRaises(RuntimeError):
            s.validate(update | {"detections":[alert | {"harden":["Local/Example"]}]},
                       set(), s.FORMAT_V4)
        for version in (s.FORMAT,s.FORMAT_V2,s.FORMAT_V3):
            with self.assertRaises(RuntimeError):
                s.validate(update,set(),version)
            with self.assertRaises(RuntimeError):
                s.validate(catalog(entry,keep),set(),version)
        before = {"viewer": OLD, "reader": OTHER}
        trees = history({HEAD: {**before, "viewer": NEW, "example-alert": OTHER}, BASE: before})
        routes = reviewed_merge(HEAD, {"viewer": NEW, "example-alert": OTHER})
        def git(command, *args):
            if command == "show":
                return self.pub.encode()
            return trees(command, *args)
        raw = (s.compact(update)+"\n").encode()
        with patch.object(s.time,"time",return_value=NOW+1):
            files=s.prepare(self.path,self.cfg,self.state,HEAD,EDIT,raw,git,
                            lambda path:routes[path.split("?")[0]],"fixture")
        for encoded in files[1:4]:
            projected=json.loads(json.loads(encoded)["payload"])
            self.assertEqual(projected["catalog"],catalog(keep))
            self.assertEqual(projected["approved"],[])
        _, live=s.previous(self.path,self.pub)
        self.assertEqual((live["catalog"],live["approved"],live["format"]),(update,["viewer"],s.FORMAT_V7))
        self.assertEqual(self.prepare(NOW+2,EDIT,update),files)

    def test_cleanup_is_v6_only_and_cannot_inherit_approval(self):
        new=rule("viewer")
        opts=dict(scanTemp=True,scanDownloads=False,removeVerifiedInstallers=True,
                  removeEmptyDirectories=False,removeOrphanedShortcuts=False,
                  verifyUninstall=False,retryCount=4,
                  installers=[dict(bytes=200,sha256=new["hashes"][0],publisher="Example Publisher")])
        full=catalog(new|{"cleanup":opts},rule("reader","2"))
        self.assertFalse(s.same_scope(new,full["entries"][0]))
        s.validate(full, {"viewer"}, s.FORMAT_V6)
        for v in list(s.FORMATS)[:-2]:
            projected=s.project(full,v)
            self.assertEqual(projected,catalog(rule("reader","2")))
            self.assertFalse(s.projected_approvals(projected,{"viewer"}))
            with self.assertRaises(RuntimeError): s.validate(full,{"viewer"},v)
        for change in ({"retryCount":5},{"command":"invalid"},{"scanTemp":False},{"installers":[]}):
            with self.assertRaises(RuntimeError):
                s.validate(catalog(new|{"cleanup":opts|change}),{"viewer"},s.FORMAT_V6)

    def test_registry_filter_never_lost_on_legacy_or_review(self):
        old=rule("viewer")
        reg=dict(uninstallNames=["Example Viewer"],publishers=["Example Corp"],scope="user",verifyUninstall=True)
        full=catalog(old|{"registry":reg},rule("reader","2"))
        self.assertFalse(s.same_scope(old,full["entries"][0]))
        s.validate(full, {"viewer"}, s.FORMAT_V7)
        for v in list(s.FORMATS)[:-1]:
            projected=s.project(full,v)
            self.assertEqual(projected,catalog(rule("reader","2")))
            self.assertFalse(s.projected_approvals(projected,{"viewer"}))
            with self.assertRaises(RuntimeError): s.validate(full,{"viewer"},v)
        for bad in [{"path":"test"},{"command":"x"},{"uninstallNames":[]},{"scope":"*"},{"publishers":["*"]}]:
            with self.assertRaises(RuntimeError):
                s.validate(catalog(old|{"registry":reg|bad}),{"viewer"},s.FORMAT_V7)

    def test_inventory_is_v5_only_and_cannot_be_approved(self):
        full = catalog(*self.lib["entries"], s.INVENTORY)
        for version in (s.FORMAT,s.FORMAT_V2,s.FORMAT_V3,s.FORMAT_V4):
            self.assertEqual(s.project(full,version),self.lib)
            with self.assertRaises(RuntimeError):
                s.validate(full, {"viewer"}, version)
        s.validate(full, {"viewer"}, s.FORMAT_V5)
        with self.assertRaises(RuntimeError):
            s.validate(full, {"viewer", s.INVENTORY["id"]}, s.FORMAT_V5)
        for change in ({"hashes":["0"*64]}, {"names":["Other"]}, {"harden":[]}, {"regex":"Example"}):
            with self.assertRaises(RuntimeError):
                s.validate(catalog(s.INVENTORY | change),set(),s.FORMAT_V5)

    def test_v3_to_v4_retains_the_original_approvals(self):
        self.install_v2()
        v3=self.prepare(NOW+1)
        record=json.loads(self.path.read_bytes())
        del record["envelope_v7"]
        del record["envelope_v6"]
        del record["envelope_v5"]
        del record["envelope_v4"]
        self.path.write_text(json.dumps(record))
        self.state["signed_format"]=s.FORMAT_V3
        upgraded=self.prepare(NOW+2)
        self.assertEqual(upgraded,v3)
        self.state["signed_format"]=s.FORMAT_V4
        self.path.write_text(json.dumps(record))
        with self.assertRaises(RuntimeError):
            self.prepare(NOW+3)

    def test_only_exact_review_can_add_or_amend_hardening(self):
        v2 = self.install_v2()
        old = {"pdf-prime": OTHER, "viewer": OLD, "reader": OTHER}
        def edit(harden, blob, reviewed_blob, tree=EDIT):
            entry = rule("viewer") | {"harden": harden}
            new = catalog(PDF, entry, rule("reader", "2"))
            raw = (s.compact(new) + "\n").encode()
            trees = history({HEAD: {**old, "viewer": blob}, BASE: old})
            routes = reviewed_merge(HEAD, {"viewer": reviewed_blob}) if reviewed_blob else {
                f"commits/{HEAD}/pulls": []}
            def git(command, *args):
                if command == "show":
                    self.assertEqual(args, (HEAD + ":rust/catalog-key.hex",))
                    return self.pub.encode()
                return trees(command, *args)
            with patch.object(s.time, "time", return_value=NOW + 1):
                return s.prepare(self.path, self.cfg, self.state, HEAD, tree, raw, git,
                                 lambda path: routes[path.split("?")[0]], "fixture")

        # A v2 approval covers the old hash. Even unchanged blob metadata
        # cannot carry it into a newly introduced hardening scope.
        for blob, reviewed_blob, approved in ((OLD, None, []), (NEW, None, []), (NEW, OLD, []),
                                               (NEW, NEW, ["viewer"])):
            self.path.write_text(json.dumps(self.record))
            files = edit(["Local/Viewer"], blob, reviewed_blob)
            self.assertEqual(self.prepare(NOW + 20, EDIT, json.loads(files[0])), files)
            feeds = [json.loads(json.loads(f)["payload"]) for f in files[1:4]]
            self.assertEqual([f["catalog"] for f in feeds], [self.lib, v2, json.loads(files[0])])
            self.assertTrue(all(f["approved"] == approved and f["sequence"] == 9 for f in feeds))
        # Amend only the hardening array after the accepted v3 revision.
        self.state["signed_format"] = s.FORMAT_V3
        self.state.update(entries=EDIT, head=BASE)
        old["viewer"] = NEW
        edit(["Roaming/Viewer"], OTHER, NEW, tree=TREE)
        _, refreshed = s.previous(self.path, self.pub)
        self.assertEqual((refreshed["approved"], refreshed["sequence"]), ([], 10))

    def test_build_sign_and_retry_without_advancing_twice(self):
        updated = catalog(rule("viewer", "3"), rule("reader", "2"))
        with patch.object(s, "reviewed", return_value={"reader"}) as gate:
            first = self.prepare(NOW + 1, EDIT, updated)
            # Publication interrupted before watcher state was saved.
            self.assertEqual(self.prepare(NOW + 120, EDIT, updated), first)
            gate.assert_called_once()
            self.assertEqual(gate.call_args.args[3:], (BASE, HEAD, updated, []))
        self.credential.assert_called_once_with(self.pub)
        _, signed = s.previous(self.path, self.pub)
        self.assertEqual((signed["sequence"], signed["approved"]), (9, ["reader"]))

    def test_errors_leave_the_signed_ledger_intact(self):
        before = self.path.read_bytes()
        with self.assertRaises(RuntimeError):
            self.prepare(NOW, key="a"*64)
        with self.assertRaises(RuntimeError):
            self.prepare(NOW, lib=catalog(rule("changed")))
        with self.assertRaises(RuntimeError):
            self.prepare(NOW, EDIT)
        with patch.object(s, "reviewed", side_effect=TimeoutError), self.assertRaises(TimeoutError):
            self.prepare(NOW, EDIT, catalog(rule("viewer", "3")))
        self.assertEqual(self.path.read_bytes(), before)
        self.credential.assert_not_called()


if __name__ == "__main__":
    unittest.main()
