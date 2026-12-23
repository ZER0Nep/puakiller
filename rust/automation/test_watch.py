"""Exercise the state transitions and GitHub release gates entirely offline."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import watch as w

class Watcher(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.settings={"baseline":"old"}
        for name,value in [("STATE",self.root),("latest",lambda:"main")]:
            p=patch.object(w,name,value)
            p.start()
            self.addCleanup(p.stop)
        for name in ("snapshot","build","align_offline","update_catalog","publish","api","run"):
            p=patch.object(w,name)
            self.addCleanup(p.stop)
            setattr(self,name,p.start())
        sign = patch.object(w.signing, "prepare", return_value=(b"{}", b"signed", b"signed-v2",
                                                                b"signed-v3", b"signed-v4",b"signed-v5",b"signed-v6",b"signed-v7", 2000000000))
        self.prepare = sign.start()
        self.addCleanup(sign.stop)
        self.snapshot.return_value=("base","old")
        self.build.return_value=self.root
        self.update_catalog.return_value="generated"
        (self.root/"catalog.json").write_text("{}")
        w.save({"head":"base","entries":"old","next_patch":0,"signed_at":2000000000})
        (self.root/"signed-state.json").write_text(json.dumps({"entries":"old"}))
        self.assertFalse(self.publish.called or self.build.called or self.api.called)

    def test_pinned_engine_update_retries_and_publishes_only_once(self):
        state={"head":"main","entries":"old","release":"2.1.7","next_patch":8,
               "signed_at":2000000000,"signed_format":w.signing.FORMAT_V7}
        w.save(state)
        self.snapshot.return_value=("main","old")
        self.settings["engine_release"]="2.1.7"
        w.tick(self.settings,"watch")
        self.build.assert_not_called()
        self.settings["engine_release"]="2.1.8"
        self.publish.side_effect=RuntimeError("remote error")
        with self.assertRaises(RuntimeError):
            w.tick(self.settings,"watch")
        self.assertEqual(json.loads((self.root/"state.json").read_bytes()),state)
        self.publish.reset_mock(side_effect=True)
        w.tick(self.settings,"watch")
        self.publish.assert_called_once_with("generated","old","2.1.8",self.root)
        with patch.object(w,"latest",lambda:"generated"):
            w.tick(self.settings,"watch")
        self.publish.assert_called_once()
        self.snapshot.return_value=("main","new")
        w.tick(self.settings,"watch")
        self.assertEqual(self.publish.call_args.args[2],"2.1.9")

    def test_offline_mismatch_blocks_publication(self):
        before=(self.root/"state.json").read_bytes()
        self.align_offline.side_effect=RuntimeError("mismatch")
        self.snapshot.return_value=("changed","new")
        with self.assertRaises(RuntimeError):
            w.tick(self.settings,"watch")
        self.publish.assert_not_called()
        self.update_catalog.assert_not_called()
        self.assertEqual(before,(self.root/"state.json").read_bytes())

    def test_skip_metadata_then_release_once(self):
        self.snapshot.return_value=("metadata","old")
        with patch.object(w,"latest",lambda:"metadata"):
            w.tick(self.settings,"watch")
        self.build.assert_not_called()
        self.snapshot.return_value=("main","new")
        w.tick(self.settings,"watch")
        self.publish.assert_called_once_with("generated","new","2.1.0",self.root)
        self.snapshot.return_value=("generated","new")
        with patch.object(w,"latest",lambda:"generated"):
            w.tick(self.settings,"watch")
        self.publish.assert_called_once()
        self.snapshot.return_value=("main","next")
        w.tick(self.settings,"watch")
        self.assertEqual(self.publish.call_args.args[2],"2.1.1")

    def test_failures_do_not_advance(self):
        self.snapshot.return_value=("changed-during-build","new")
        with self.assertRaises(RuntimeError):
            w.tick(self.settings,"watch")
        self.snapshot.return_value=("main","new")
        self.publish.side_effect=RuntimeError("remote error")
        with self.assertRaises(RuntimeError):
            w.tick(self.settings,"watch")
        self.assertEqual(json.loads((self.root/"state.json").read_text())["entries"],"old")
        (self.root/"state.json").unlink()
        with self.assertRaises(RuntimeError):
            w.tick(self.settings,"watch")

    def test_first_signed_upgrade_then_hourly_refresh(self):
        w.save({"head":"main","entries":"old","release":"2.1.0","next_patch":1})
        self.snapshot.return_value=("main","old")
        w.tick(self.settings,"watch")
        self.publish.assert_called_once_with("generated","old","2.1.1",self.root)
        self.update_catalog.assert_called_with("main",b"{}",b"signed",b"signed-v2",b"signed-v3",b"signed-v4",b"signed-v5",b"signed-v6",b"signed-v7")
        with patch.object(w,"latest",lambda:"generated"), patch.object(w.time,"time",return_value=2000000000+15*86400):
            self.snapshot.return_value=("generated","old")
            w.tick(self.settings,"watch")
        self.build.assert_called_once()
        self.publish.assert_called_once()
        self.assertEqual(self.prepare.call_count,2)

    def test_existing_v4_state_receives_v5_even_without_new_entries(self):
        w.save({"head":"main","entries":"old","release":"2.1.7","next_patch":8,"signed_at":2000000000,
                "signed_format":w.signing.FORMAT_V4})
        self.snapshot.return_value=("main","old")
        with patch.object(w.time,"time",return_value=2000000030):
            w.tick(self.settings,"watch")
            self.update_catalog.assert_called_once_with("main",b"{}",b"signed",b"signed-v2",b"signed-v3",b"signed-v4",b"signed-v5",b"signed-v6",b"signed-v7")
            with patch.object(w,"latest",lambda:"generated"):
                w.tick(self.settings,"watch")
        self.snapshot.assert_called_once()
        self.prepare.assert_called_once()
        self.build.assert_not_called()
        self.publish.assert_not_called()

    def test_bad_release_digest_and_incomplete_upload(self):
        good={"name":"example","digest":"sha256:abc","state":"uploaded"}
        want={"example":"sha256:abc"}
        w.verify_assets({"assets":[good]},want)
        for assets in ([],[good,good],[dict(good,digest="wrong")],[dict(good,state="starter")]):
            with self.assertRaises(RuntimeError):
                w.verify_assets({"assets":assets},want)

class SourcePins(unittest.TestCase):
    def test_both_entry_points_require_approval(self):
        head = "1" * 40
        ids = {"FETCH_HEAD":head, head+":rust":"2"*40, head+":library/entries":"3"*40,
               head+":puakiller-l.rs":"4"*40, head+":puakiller-o.rs":"5"*40}
        def git(command, *args):
            if command=="rev-parse":
                return ids[args[0]].encode("ascii")
        cfg = {"rust":ids[head+":rust"], "sources":{s:ids[head+":"+s] for s in w.BIN_SOURCES}}
        with patch.object(w,"git",git),patch.object(w,"run"):
            self.assertEqual(w.snapshot(cfg), (head, ids[head+":library/entries"]))
            for name in ("rust", *w.BIN_SOURCES):
                with self.subTest(name=name), patch.dict(ids, {head+":"+name:"9"*40}), self.assertRaises(RuntimeError):
                    w.snapshot(cfg)

class Publication(unittest.TestCase):
    def test_all_signed_feeds_in_one_nonforced_commit(self):
        head, base, tree, commit = (c*40 for c in "abcd")
        with (patch.object(w, "git", side_effect=[b"", base.encode()]),
              patch.object(w, "run", return_value=b"0"*40), patch.object(w, "api") as api):
            api.side_effect = [{"sha": tree}, {"sha": commit}, {}]
            self.assertEqual(w.update_catalog(head, b"full", b"legacy", b"v2", b"v3", b"v4", b"v5", b"v6", b"current"), commit)
            create, publish, advance = [call.args for call in api.call_args_list]
            self.assertEqual(create[:2], ("git/trees", "POST"))
            self.assertEqual(create[2]["base_tree"], base)
            self.assertEqual({e["path"]: e["content"] for e in create[2]["tree"]},
                             {"library/catalog.json": "full", "library/signed.json": "legacy",
                              "library/signed-v2.json": "v2", "library/signed-v3.json": "v3",
                              "library/signed-v4.json": "v4", "library/signed-v5.json": "v5", "library/signed-v6.json": "v6", "library/signed-v7.json": "current"})
            self.assertEqual(publish[:2], ("git/commits", "POST"))
            self.assertEqual((publish[2]["parents"], publish[2]["tree"]), ([head], tree))
            self.assertEqual(advance, ("git/refs/heads/main", "PATCH", {"sha": commit, "force": False}))

    def test_index_delay_and_direct_push(self):
        path = "commits/" + "a"*40 + "/pulls?per_page=100&page=1"
        with patch.object(w.time, "sleep"), patch.object(w, "run") as run:
            run.side_effect = [b"[]", b"[1]", b"[]", b"[]", b"[]"]
            self.assertEqual(w.api(path), [1])
            self.assertEqual(w.api(path), [])
            self.assertEqual(run.call_count, 5)

    def test_only_complete_drafts_become_public(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)
            for name in w.ASSETS:
                (out/name).write_text(name)
            digest=w.digests(out)
            for corrupt in [False,True]:
                uploaded=[]
                draft={"id":123,"draft":True,"assets":uploaded,"body":"<!-- puakiller-library entries -->"}
                def api(path,method="GET",body=None):
                    if path.startswith("releases?"):return []
                    if method=="PATCH":
                        self.assertFalse(corrupt)
                        self.assertEqual(len(uploaded),3)
                        draft.update(body,tag_name="v2.1.0")
                    return draft
                def run(*cmd):
                    if cmd[:3]==("gh","release","upload"):
                        name=cmd[4].name
                        uploaded.append({"name":name,"state":"uploaded","digest":"bad" if corrupt else digest[name]})
                    return b""
                with patch.object(w,"api",api),patch.object(w,"run",run),patch.object(w,"latest",lambda:"head"):
                    if corrupt:
                        with self.assertRaises(RuntimeError):
                            w.publish("head","entries","2.1.0",out)
                    else:
                        w.publish("head","entries","2.1.0",out)
                    self.assertEqual(draft["draft"],corrupt)

if __name__=="__main__":
    unittest.main()
