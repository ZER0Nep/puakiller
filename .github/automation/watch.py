#!/usr/bin/env python3
"""Devlab release watcher. Only the installed copy runs. Never check out a contributor branch."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

REPO = "ZER0Nep/puakiller"
REMOTE = f"https://github.com/{REPO}.git"
STATE = Path("/var/lib/puakiller-builder")
CONFIG = Path("/opt/puakiller-builder/config.json")
BIN_SOURCES = ("puakiller-l.rs", "puakiller-o.rs")
ASSETS = ("puakiller-l.exe", "puakiller-o.exe", "SHA256SUMS.txt")
ENTRY = re.compile(r"library/entries/[a-z0-9]+(?:-[a-z0-9]+)*\.json")
CATALOG = "library/catalog.json"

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
    return json.loads(run(*args, data=json.dumps(body).encode() if body is not None else None))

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
    image = config["image"]
    require(re.fullmatch("sha256:[0-9a-f]{64}",image),"expected a pinned local builder image")
    require(re.fullmatch(r"2\.1\.\d{1,5}",version), "invalid release version")
    shutil.copytree(STATE/"cargo-seed", work/".cargo-cache")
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
    require(len(lib)<=262144 and len(json.loads(lib)["entries"])==count,"entry count mismatch")
    lines = []
    for name in ASSETS[:2]:
        blob = (out/name).read_bytes()
        require(blob.startswith(b"MZ") and lib in blob and version.encode("utf-16le") in blob, "unexpected PE")
        lines.append(f"{hashlib.sha256(blob).hexdigest()}  {name}\n")
    require((out/ASSETS[-1]).read_text()=="".join(lines), "checksum mismatch")
    return out

def update_catalog(head, lib):
    if git("show",head+":"+CATALOG)==lib:
        return head
    # Build the commit against this exact parent. A competing push causes a
    # non-fast-forward rejection. No forced updates and no edits to entries.
    tree = api("git/trees","POST",{
        "base_tree":oid(git("rev-parse",head+"^{tree}")),
        "tree":[{"path":CATALOG,"mode":"100644","type":"blob","content":lib.decode("utf-8")}]
    })
    commit = api("git/commits","POST",{
        "message":"Refresh the generated PUA catalog", "parents":[head], "tree":tree["sha"]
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
                "- **puakiller-o.exe** fetches the latest validated library from GitHub and falls back to the embedded copy.\n\n"
                "Running either build permanently removes eligible EXEs with approved SHA-256 matches. "
                "Other matches are logged for review.\n\n"+marker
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
    if mode=="watch":
        require(state is not None, "initialize the migration baseline explicitly first")
        if latest()==state["head"]:
            return
    head, entries = snapshot(config)
    if mode=="initialize":
        require(state is None and entries==config["baseline"],"refusing to skip an existing change")
        save({"head":head,"entries":entries,"next_patch":0})
        print("Armed at migration baseline. No release created.")
        return
    if mode=="watch" and entries==state["entries"]:
        save({**state,"head":head})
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
        head = update_catalog(head,(out/"catalog.json").read_bytes())
        publish(head,entries,version,out)
        save({"head":head,"entries":entries,"next_patch":state["next_patch"]+1,"release":version})
        print("Published",version,entries)

def main():
    import fcntl
    os.umask(0o077)
    parser=argparse.ArgumentParser()
    parser.add_argument("mode",choices=["initialize","test","watch"])
    args=parser.parse_args()
    os.environ.update(GIT_TERMINAL_PROMPT="0",GH_PROMPT_DISABLED="1",GH_PAGER="cat",
                      GIT_CONFIG_GLOBAL="/dev/null",GIT_CONFIG_NOSYSTEM="1")
    with (STATE/"lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        tick(json.loads(CONFIG.read_bytes()),args.mode)

if __name__=="__main__":
    main()
