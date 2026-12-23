#!/usr/bin/env python3
"""Release watcher. Only the installed copy runs. Never check out a contributor branch."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import sys
import time

# The service uses -I. Import helper modules only from the installed directory.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import signing

REPO = "TOTH-INC/puakiller"
REMOTE = f"https://github.com/{REPO}.git"
STATE = Path("/var/lib/puakiller-builder")
CONFIG = Path("/opt/puakiller-builder/config.json")
BIN_SOURCES = ("puakiller-l.rs", "puakiller-o.rs")
ASSETS = ("puakiller-l.exe", "puakiller-o.exe", "SHA256SUMS.txt")
ENTRY = re.compile(r"library/entries/[a-z0-9]+(?:-[a-z0-9]+)*\.json")
CATALOG = "library/catalog.json"
SIGNED = "library/signed.json"
SIGNED_V2 = "library/signed-v2.json"
SIGNED_V3 = "library/signed-v3.json"
SIGNED_V4 = "library/signed-v4.json"
SIGNED_V6 = "library/signed-v6.json"
SIGNED_V7 = "library/signed-v7.json"
SIGNED_V5 = "library/signed-v5.json"

def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)

def run(*cmd, data=None, timeout=90, cwd=None):
    return subprocess.run(cmd, check=True, input=data, stdout=subprocess.PIPE,
                          timeout=timeout, cwd=cwd).stdout

def api(endpoint, method="GET", body=None):
    args = ["gh", "api", "--method", method, f"repos/{REPO}/{endpoint}"]
    if body is not None:
        args += ["--input", "-"]
    result = json.loads(run(*args, data=json.dumps(body).encode() if body is not None else None))
    # A webhook may arrive before GitHub has indexed the merge. Only retry
    # this read. Never retry writes or turn missing reviews into approvals.
    if method == "GET" and re.fullmatch(r"commits/[0-9a-f]{40}/pulls[?]per_page=100&page=1", endpoint):
        for delay in (2, 5):
            if result != []:
                break
            time.sleep(delay)
            result = json.loads(run(*args))
    return result

def git(*args):
    return run("git", "--git-dir", STATE/"mirror.git", *args)

def oid(raw):
    value = raw.decode("ascii").strip()
    require(re.fullmatch("[0-9a-f]{40}", value), "invalid git identifier")
    return value

def latest():
    return oid(run("git", "ls-remote", "--exit-code", REMOTE, "refs/heads/main").split()[0])

def snapshot(config):
    if not (STATE/"mirror.git").exists():
        run("git", "init", "--bare", "-q", STATE/"mirror.git")
    git("fetch", "--quiet", "--no-tags", "--depth=1", REMOTE, "refs/heads/main")
    head = oid(git("rev-parse","FETCH_HEAD"))
    rust = oid(git("rev-parse", head+":rust"))
    require(rust == config["rust"], "Rust source changed. Review it before updating the installed tree pin.")
    for source in BIN_SOURCES:
        blob = oid(git("rev-parse", head+":"+source))
        require(blob == config["sources"][source], f"Review the changed {source} before updating its pin.")
    entries = oid(git("rev-parse", head+":library/entries"))
    return head, entries

def materialize(work, head):
    # Raw blob reads only. Never run checkout filters, submodules, links or downloaded automation.
    total = count = 0
    for row in git("ls-tree", "-rlz", head, "rust", "library/entries", *BIN_SOURCES).split(b"\0"):
        if not row:
            continue
        meta, raw = row.split(b"\t",1)
        mode, kind, sha, size = meta.split()
        name = raw.decode("ascii")
        require(mode in (b"100644",b"100755") and kind==b"blob", "unsupported file type")
        if name.startswith("library/"):
            require(ENTRY.fullmatch(name) and int(size)<=32768 and len(Path(name).stem)<=64, "invalid library path")
            count += 1
            total += int(size)
            require(count<=512 and total<=1024*1024,"oversized library")
        else:
            require(name in BIN_SOURCES or (name.startswith("rust/") and ".." not in name.split("/")),
                    "unexpected source path")
        path = work/name
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(git("cat-file", "blob", oid(sha)))
    require(count>0, "empty library")
    return count

def build(config, work, head, version):
    count = materialize(work, head)
    shutil.copytree(STATE/"cargo-seed", work/".cargo-cache")
    return compile_bundle(config, work, version, count)


def compile_bundle(config, work, version, count):
    image = config["image"]
    require(re.fullmatch("sha256:[0-9a-f]{64}",image),"expected a pinned local builder image")
    require(re.fullmatch(r"2\.1\.\d{1,5}",version), "invalid release version")
    subprocess.run(["docker", "run", "--rm", "--pull=never", "--network=none",
            "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
            "--user", f"{os.getuid()}:{os.getgid()}", "--cpus=3", "--memory=4g", "--pids-limit=384",
            "--tmpfs", "/tmp:rw,nosuid,nodev,size=512m",
            "--mount",f"type=bind,src={work},dst=/work", "-w", "/work/rust",
            "-e",f"PUA_RELEASE={version}",image,"python3","build/release.py"],check=True, timeout=1000)
    out = work/"rust/target/bundle"
    require(out.resolve()==out and all((out/p).is_file() and not (out/p).is_symlink()
            for p in (*ASSETS,"catalog.json")),"incomplete build")
    lib = (out/"catalog.json").read_bytes()
    require(len(lib)<=262144, "oversized catalog")
    catalog = json.loads(lib)
    require(len(catalog["entries"])+len(catalog.get("detections", []))==count,"entry count mismatch")
    lines = []
    for name in ASSETS[:2]:
        blob = (out/name).read_bytes()
        require(blob.startswith(b"MZ") and lib in blob and version.encode("utf-16le") in blob, "unexpected PE")
        lines.append(f"{hashlib.sha256(blob).hexdigest()}  {name}\n")
    require((out/ASSETS[-1]).read_text()=="".join(lines), "checksum mismatch")
    return out

def offline_input(ledger, config, entries, raw, signed_v7):
    # The local signing ledger authenticates the exact reviewed snapshot. Never
    # take approval IDs from the checkout, a webhook or a PR-supplied list.
    verified = signing.previous(ledger, config["catalog_key"])
    require(verified is not None, "missing local signing ledger")
    record, payload = verified
    require(record["entries"] == entries and payload["format"] == signing.FORMAT_V7
            and record["envelope_v7"].encode() == signed_v7, "unexpected approval snapshot")
    require((signing.compact(payload["catalog"]) + "\n").encode() == raw,
            "approval catalog does not match the tested release")
    now = int(time.time())
    require(payload["issued"] <= now + 300 and now < payload["expires"]
            and 0 < payload["expires"] - payload["issued"] <= signing.LIFETIME,
            "approval snapshot outside validity period")
    allowed = set(payload["approved"])
    rows = [r for r in payload["catalog"]["entries"] if r["id"] in allowed]
    require(rows and len(rows) == len(payload["approved"]) == len(allowed)
            and all(r.get("hashes") and "authenticode" not in r and
                    r["id"] not in {"wps-office", "kingsoft-antivirus"} for r in rows),
            "unsupported or empty offline approval set")
    return (json.dumps({"schema": 1, "entries": rows}, ensure_ascii=False, indent=2)+"\n").encode()


def align_offline(out, config, version, entries, ledger, raw, signed_v7):
    # Only replace the data input in this disposable Docker build tree. Neither
    # executable can be published until the final artifacts match the ledger.
    approved = offline_input(ledger, config, entries, raw, signed_v7)
    work = out.parents[2]
    require(out == work/"rust/target/bundle" and out.resolve() == out
            and (out/"catalog.json").read_bytes() == raw, "unexpected build workspace")
    path = work/"rust/approved.json"
    require(path.is_file() and path.resolve() == path, "invalid build approval input")
    if path.read_bytes() != approved:
        catalog = json.loads(raw)
        count = len(catalog["entries"]) + len(catalog.get("detections", []))
        path.write_bytes(approved)
        # Reuse the sandbox's Cargo cache. A new review or revocation has
        # changed the embedded bytes, so retest and rebuild before upload.
        require(compile_bundle(config, work, version, count) == out, "unexpected rebuilt path")
    require((out/"catalog.json").read_bytes() == raw and path.read_bytes() == approved
            and approved in (out/ASSETS[0]).read_bytes(), "offline EXE approval mismatch")
    print("Verified offline approval parity:", len(json.loads(approved)["entries"]), "reviewed rules.")


def update_catalog(head, lib, signed, signed_v2, signed_v3, signed_v4, signed_v5, signed_v6, signed_v7):
    files = {CATALOG:lib, SIGNED:signed, SIGNED_V2:signed_v2, SIGNED_V3:signed_v3, SIGNED_V4:signed_v4, SIGNED_V5:signed_v5, SIGNED_V6:signed_v6, SIGNED_V7:signed_v7}
    current = {}
    for item in git("ls-tree", "-z", head, *files).split(b"\0"):
        if item:
            meta, path = item.split(b"\t", 1)
            mode, kind, blob = meta.split()
            if mode == b"100644" and kind == b"blob":
                current[path.decode()] = oid(blob)
    if all(current.get(p) == oid(run("git", "hash-object", "--stdin", data=body))
           for p,body in files.items()):
        return head
    # Build the commit against this exact parent. A competing push causes a
    # non-fast-forward rejection. No forced updates and no edits to entries.
    tree = api("git/trees","POST",{
        "base_tree":oid(git("rev-parse",head+"^{tree}")),
        "tree":[{"path":p,"mode":"100644","type":"blob","content":body.decode("utf-8")}
                for p,body in files.items()]
    })
    commit = api("git/commits","POST",{
        "message":"Publish the validated PUA catalog and signed approvals", "parents":[head], "tree":tree["sha"]
    })["sha"]
    require(re.fullmatch(r"[a-f0-9]{40}",commit), "invalid generated commit")
    api("git/refs/heads/main","PATCH",{"sha":commit,"force":False})
    return commit

def digests(out):
    return {name:"sha256:"+hashlib.sha256((out/name).read_bytes()).hexdigest() for name in ASSETS}

def verify_assets(release, expected):
    require(len(release["assets"])==len(expected) and all(
            asset.get("state")=="uploaded" and asset.get("digest")==expected.get(asset["name"])
            and asset["name"] in expected for asset in release["assets"])
            and {a["name"] for a in release["assets"]}==set(expected), "remote assets differ from tested build")

def publish(head, entries, version, out):
    tag = "v"+version
    marker = f"<!-- puakiller-library {entries} -->"
    expected = digests(out)
    releases = api("releases?per_page=100")
    existing = [r for r in releases if r["tag_name"]==tag]
    require(len(existing)<=1, "tag collision")
    if existing:
        release = existing[0]
        require(marker in (release.get("body") or ""), "release tag already in use")
        if not release["draft"]:
            verify_assets(release,expected)
            return
    else:
        require(not run("git","ls-remote",REMOTE,"refs/tags/"+tag).strip(), "tag already exists")
        release = api("releases","POST",{
            "tag_name":tag, "target_commitish":head, "name":"PUA Killer "+tag, "draft":True,
            "body":"Windows x64. Both builds are unsigned. Compare the downloads against SHA256SUMS.txt.\n\n"
                "- **puakiller-l.exe** uses the included library offline.\n"
                "- **puakiller-o.exe** verifies signed rules from GitHub. If verification fails or the feed is unavailable, it only reports detections.\n\n"
                "From v2.1.14, JSON rules can filter installed apps by name, publisher and registration scope. SYSTEM also reads offline user registrations. Registry matches alone cannot authorize deletion. Update the online EXE once for v7 rules. The offline EXE embeds the same reviewed rules as the signed online "
                "library at release time. [Contribute one JSON file](https://github.com/TOTH-INC/puakiller/tree/"
                +tag+"/library). No Rust edit needed for supported rules.\n\n"
                "**A normal launch automatically attempts to uninstall classic WPS Office for the current user.** "
                "Close WPS first. This requires a non-elevated owner and a verified quiet uninstaller. "
                "Both EXEs run without arguments. "
                "Running either build permanently removes eligible EXEs with approved SHA-256 matches. "
                "New removeIf conditions can further restrict approved file removals. "
                "Defender PUA alerts are historical findings for review only. "
                "\n\n**SYSTEM policy** attempts silent removal of verified machine-wide WPS Office "
                "installations. For classic per-user Kingsoft WPS, SYSTEM permanently removes only "
                "verified editor EXEs across local profiles, even when signed out. This is partial "
                "cleanup. Settings, registration and updaters may remain. Store apps are excluded. "
                "SYSTEM also permanently removes approved WPS installers in profile Downloads and Local Temp trees "
                "after matching size, SHA-256 and Authenticode. "
                "SYSTEM protects missing, approved AppData folders across all validated profiles. "
                "Existing folder permissions stay unchanged. [ACL rules](https://github.com/TOTH-INC/puakiller/"
                "tree/"+tag+"/library#reinstall-protection-acls)\n\n"+marker
        })
    rid = release["id"]
    require(release["draft"] and isinstance(rid,int),"expected draft")
    present = {a["name"]:a for a in release["assets"]}
    require(set(present)<=set(ASSETS), "unexpected draft assets")
    for name in ASSETS:
        if name in present and present[name].get("digest")==expected[name] and present[name]["state"]=="uploaded":
            continue
        if name in present:
            a = present[name]
            require(a.get("state")=="starter" and a.get("size")==0,"draft content conflict")
            run("gh","api","--method","DELETE",f"repos/{REPO}/releases/assets/{a['id']}")
        run("gh","release","upload",tag,out/name,"--repo",REPO)
    draft = api(f"releases/{rid}")
    require(draft["draft"] and marker in draft["body"], "draft changed")
    verify_assets(draft,expected)
    require(latest()==head, "main changed during upload")
    result = api(f"releases/{rid}","PATCH",{"draft":False,"make_latest":"true","target_commitish":head})
    require(not result["draft"] and result["tag_name"]==tag, "not published")
    verify_assets(result,expected)

def save(state):
    tmp=STATE/"state.tmp"
    tmp.write_text(json.dumps(state,indent=2)+"\n")
    tmp.replace(STATE/"state.json")

def tick(config, mode):
    path = STATE/"state.json"
    state = json.loads(path.read_bytes()) if path.exists() else None
    engine_release = False
    if mode=="watch":
        require(state is not None, "restore the release and signing state before starting")
        # Only the installed operator config may request a code-only build.
        # snapshot() still checks the exact pinned Rust and entry point trees.
        # Successful publication increments next_patch, consuming the request.
        engine_release = config.get("engine_release") == "2.1."+str(state["next_patch"])
        if (not engine_release and state.get("signed_format")==signing.FORMAT_V7
                and state.get("signed_at") and time.time() < state["signed_at"] + signing.REFRESH
                and latest()==state["head"]):
            return
    head, entries = snapshot(config)
    ledger = STATE/"signed-state.json"
    require(mode in ("watch", "test"), "unsupported mode")
    if mode=="watch" and not engine_release and entries==state["entries"] and state.get("signed_at") and (
            json.loads(ledger.read_bytes())["entries"] == entries):
        *files, issued = signing.prepare(ledger, config, state, head, entries, None, git, api, REMOTE)
        require(latest()==head, "main changed during catalog check")
        head = update_catalog(head, *files)
        save({**state,"head":head,"signed_at":issued,"signed_format":signing.FORMAT_V7})
        print("Entries unchanged. No release.")
        return
    version = "2.1."+str(state["next_patch"] if state else 0)
    with tempfile.TemporaryDirectory(dir=STATE,prefix="build-") as directory:
        out = build(config,Path(directory),head,version)
        if mode=="test":
            require(git("show",head+":"+CATALOG)==(out/"catalog.json").read_bytes(),
                    "checked-in catalog does not match the test snapshot")
            print("Build verified. No GitHub writes.")
            return
        require(latest()==head, "main changed during build, retrying on the next tick")
        *files, issued = signing.prepare(ledger, config, state, head, entries,
                                        (out/"catalog.json").read_bytes(), git, api, REMOTE)
        align_offline(out, config, version, entries, ledger, files[0], files[-1])
        require(latest()==head, "main changed during offline approval check")
        head = update_catalog(head, *files)
        publish(head,entries,version,out)
        save({"head":head,"entries":entries,"next_patch":state["next_patch"]+1,"release":version,
              "signed_at":issued,"signed_format":signing.FORMAT_V7})
        print("Published",version,entries)

def main():
    import fcntl
    os.umask(0o077)
    parser=argparse.ArgumentParser()
    parser.add_argument("mode",choices=["test","watch"])
    args=parser.parse_args()
    os.environ.update(GIT_TERMINAL_PROMPT="0",GH_PROMPT_DISABLED="1",GH_PAGER="cat",
                      GIT_CONFIG_GLOBAL="/dev/null",GIT_CONFIG_NOSYSTEM="1")
    with (STATE/"lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        tick(json.loads(CONFIG.read_bytes()),args.mode)

if __name__=="__main__":
    main()
