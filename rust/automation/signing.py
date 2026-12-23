"""Sign validated detection data and the exact subset reviewed for deletion."""
import hashlib
import json
import os
from pathlib import Path
import re
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from reviews import approved_by_owner

FORMAT = "puakiller-library-v1"
FORMAT_V2 = "puakiller-library-v2"
FORMAT_V3 = "puakiller-library-v3"
FORMAT_V4 = "puakiller-library-v4"
FORMAT_V7 = "puakiller-library-v7"
FORMAT_V6 = "puakiller-library-v6"
FORMAT_V5 = "puakiller-library-v5"
INVENTORY = {"id": "kingsoft-antivirus", "label": "Kingsoft Antivirus", "names": ["Kingsoft Antivirus"],
             "source": "https://www.trendmicro.com/vinfo/us/threat-encyclopedia/malware/PUA.Win32.KingSoft.AW"}
FORMATS = {FORMAT: "envelope", FORMAT_V2: "envelope_v2", FORMAT_V3: "envelope_v3",
           FORMAT_V4: "envelope_v4", FORMAT_V5: "envelope_v5", FORMAT_V6: "envelope_v6", FORMAT_V7: "envelope_v7"}
DAY = 86400
LIFETIME = 30 * DAY
REFRESH = 14 * DAY
OWNER = 83472500
SCOPE = ("id", "label", "folders", "hashes", "hashFilename", "source", "harden", "removeIf", "cleanup", "registry")


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def compact(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def credential(public_hex):
    # Supplied by systemd only to the installed publisher, never mounted into Docker.
    path = Path(os.environ["CREDENTIALS_DIRECTORY"]) / "catalog_ed25519"
    key = Ed25519PrivateKey.from_private_bytes(path.read_bytes())
    require(key.public_key().public_bytes_raw().hex() == public_hex, "wrong signing key")
    return key


# Only the pre-existing built-in WPS identity has an equivalent legacy form.
LEGACY_OFFICE = {'uninstallNames': ['WPS Office', 'Kingsoft Office'], 'publishers': ['WPS SOFTWARE PTE. LTD.', 'Zhuhai Kingsoft Office Software Co., Ltd.', 'Zhuhai Kingsoft Office Software Co.,Ltd', 'Beijing Kingsoft Office Software, Inc.', 'Kingsoft Corp.', 'Kingsoft Office Software Inc.'], 'scope': 'allUsers', 'verifyUninstall': True}


def project(catalog, version):
    # Older readers reject unknown fields. Hardening is a separate action,
    # but Authenticode is a detection condition so v1 omits the entire rule.
    require(version in FORMATS, "unknown catalog format")
    if version == FORMAT_V7:
        return catalog
    entries = []
    for rule in catalog["entries"]:
        if "registry" not in rule:
            entries.append(rule)
        elif rule["id"] == "wps-office" and rule["registry"] == LEGACY_OFFICE:
            entries.append({k:v for k,v in rule.items() if k != "registry"})
    require(entries, "empty legacy catalog")
    catalog = {**catalog, "entries": entries}
    if version == FORMAT_V6:
        return catalog
    # An older reader must never see a hash without its restrictions.
    catalog = {**catalog, "entries": [e for e in catalog["entries"] if "cleanup" not in e]}
    require(catalog["entries"],"empty legacy catalog")
    if version == FORMAT_V5:
        return catalog
    # Older clients reject the reserved name and would discard the full feed.
    catalog = {**catalog, "entries": [e for e in catalog["entries"] if e["id"] != INVENTORY["id"]]}
    require(catalog["entries"], "empty legacy catalog")
    if version == FORMAT_V4:
        return catalog
    # Without the extra condition an old client could delete the wrong
    # copy. Omit the entire gated rule, including its approval, on v1-v3.
    entries = []
    for rule in catalog["entries"]:
        if "removeIf" in rule:
            continue
        if {"aliases", "regex", "exclude"}.intersection(rule):
            # Keep only explicitly supplied names on readers that predate v4.
            if not rule.get("names"):
                continue
            rule = {k: v for k, v in rule.items() if k in ("id", "label", "names", "source")}
        entries.append(rule)
    if version != FORMAT_V3:
        entries = [{k: v for k, v in e.items() if k != "harden"} for e in entries
                   if e["id"] != "wps-office" and (version != FORMAT or "authenticode" not in e)]
    require(entries, "empty legacy catalog")
    return {"schema": catalog["schema"], "entries": entries}


def projected_approvals(projected, approved):
    return sorted({e["id"] for e in projected["entries"]} & set(approved))


def validate(catalog, approved, version):
    require(version in FORMATS, "unknown catalog format")
    require(version in (FORMAT_V4, FORMAT_V5, FORMAT_V6, FORMAT_V7) or "detections" not in catalog, "unsupported alert format")
    ids = {e["id"] for e in catalog["entries"]}
    for alert in catalog.get("detections", []):
        require(set(alert) == {"id","label","source","detect"} and alert["id"] not in ids
                and alert["id"] not in approved and isinstance(alert["detect"],dict)
                and set(alert["detect"]) == {"defenderAnyOf","minEvents"},
                "unexpected alert data or approval")
        ids.add(alert["id"])
    for rule in catalog["entries"]:
        require("detect" not in rule, "alert in executable rules")
        if "registry" in rule:
            r = rule["registry"]
            require(version == FORMAT_V7 and isinstance(r,dict)
                    and {"uninstallNames","scope","verifyUninstall"} <= set(r)
                    <= {"uninstallNames","scope","verifyUninstall","publishers"}
                    and r["scope"] in ("allUsers","machine","user")
                    and type(r["verifyUninstall"]) is bool, "invalid registry rule")
            for key, count, size in (("uninstallNames",32,100),("publishers",16,150)):
                if key not in r:
                    continue
                values = r[key]
                require(isinstance(values,list) and 1 <= len(values) <= count
                        and all(isinstance(v,str) and 2 <= len(v) <= size and v.strip()==v
                                and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9 ._()+,&-]*",v) for v in values)
                        and len({v.lower() for v in values}) == len(values),"invalid registry filters")
            if rule["id"] in (INVENTORY["id"], "wps-office"):
                require(set(r["uninstallNames"]) <= set(INVENTORY["names"] if rule["id"] == INVENTORY["id"]
                        else LEGACY_OFFICE["uninstallNames"]), "reserved registry identity")
        if rule["id"] == INVENTORY["id"]:
            require(version in (FORMAT_V5,FORMAT_V6, FORMAT_V7) and {k:v for k,v in rule.items() if k!="registry"} == INVENTORY and rule["id"] not in approved,
                    "invalid inventory entry or approval")
            continue
        if {"aliases", "regex", "exclude"}.intersection(rule):
            require(version in (FORMAT_V4, FORMAT_V5, FORMAT_V6, FORMAT_V7) and rule["id"] not in approved
                    and rule["id"] not in {"wps-office", "pdf-view", "manualz-pdf", "pdf-prime"}
                    and set(rule) <= {"id", "label", "source", "names", "aliases", "regex", "exclude", "registry"},
                    "display matches must be v4 detection-only rules")
            if "aliases" in rule:
                require(isinstance(rule["aliases"], list) and 1 <= len(rule["aliases"]) <= 32
                        and all(isinstance(a, str) and 3 <= len(a) <= 100 for a in rule["aliases"]),
                        "invalid aliases")
            if "regex" in rule:
                require(isinstance(rule["regex"], str) and 3 <= len(rule["regex"]) <= 192,
                        "invalid display regex")
            if "exclude" in rule:
                # The pinned Rust validator checks membership in the regex.
                # Do not evaluate contributor patterns in the signing service.
                excluded = rule["exclude"]
                require("regex" in rule and isinstance(excluded, list) and 1 <= len(excluded) <= 32
                        and all(isinstance(n, str) and 3 <= len(n) <= 100 for n in excluded),
                        "invalid display exclusions")
                keys = {n.lower() for n in excluded}
                require(len(keys) == len(excluded) and keys.isdisjoint(
                    n.lower() for field in ("aliases", "names") for n in rule.get(field, [])),
                    "duplicate or conflicting display exclusion")
        if "cleanup" in rule:
            c=rule["cleanup"]
            flags={"scanTemp","scanDownloads","removeVerifiedInstallers","removeEmptyDirectories","removeOrphanedShortcuts","verifyUninstall"}
            require(version in (FORMAT_V6,FORMAT_V7) and rule.get("hashes") and "authenticode" not in rule
                    and rule["id"] not in {"wps-office","manualz-pdf","pdf-prime"}
                    and isinstance(c,dict) and set(c)-{"installers","machineMsi"}==flags|{"retryCount"}
                    and all(type(c[k]) is bool for k in flags)
                    and type(c["retryCount"]) is int and 1<=c["retryCount"]<=4
                    and c["removeVerifiedInstallers"]==(c["scanTemp"] or c["scanDownloads"])==bool(c.get("installers"))
                    and (not c["verifyUninstall"] or rule.get("names"))
                    and (not (c["removeEmptyDirectories"] or c["removeOrphanedShortcuts"]) or rule.get("folders")),
                    "invalid reviewed cleanup options")
            if "machineMsi" in c:
                m=c["machineMsi"]
                require(c["verifyUninstall"] and isinstance(m,dict)
                        and set(m)=={"productCode","publisher","filename","sha256"}
                        and all(isinstance(v,str) and v for v in m.values())
                        and re.fullmatch(r"\{[0-9A-F]{8}(?:-[0-9A-F]{4}){3}-[0-9A-F]{12}\}",m["productCode"])
                        and len(rule["names"])==1 and len(rule.get("folders",[]))==1
                        and m["sha256"] in rule["hashes"] and m["filename"] in rule.get("markers",[])
                        and "removeIf" not in rule,"invalid machine MSI policy")
            setups=c.get("installers",[])
            require(isinstance(setups,list) and len(setups)<=32 and all(isinstance(i,dict)
                    and set(i)=={"sha256","bytes","publisher"} and i["sha256"] in rule["hashes"]
                    and type(i["bytes"]) is int and 68<=i["bytes"]<=2147483648
                    and isinstance(i["publisher"],str) and 3<=len(i["publisher"])<=128 for i in setups)
                    and len({i["sha256"] for i in setups})==len(setups),"invalid installer identity")
        if "removeIf" in rule:
            condition = rule["removeIf"]
            require(version in (FORMAT_V4, FORMAT_V5, FORMAT_V6, FORMAT_V7) and rule.get("hashes") and isinstance(condition,dict)
                    and set(condition) == {"scope", "bytes"}
                    and condition["scope"] in ("appData","installer")
                    and (condition["scope"] != "appData" or rule.get("folders"))
                    and type(condition["bytes"]) is int and 68 <= condition["bytes"] <= 2**53-1,
                    "invalid file condition")
        if rule["id"] == "wps-office":
            require(version in (FORMAT_V3, FORMAT_V4, FORMAT_V5, FORMAT_V6, FORMAT_V7) and not rule.get("hashes") and not rule.get("harden"),
                    "WPS Office is inventory-only in signed feeds")
        if "authenticode" in rule:
            require(version != FORMAT and isinstance(rule["authenticode"], dict)
                    and not rule.get("hashes"), "invalid detection-only Authenticode rule")
        if "harden" in rule:
            require(version in (FORMAT_V3, FORMAT_V4, FORMAT_V5, FORMAT_V6, FORMAT_V7) and rule.get("hashes")
                    and isinstance(rule["harden"], list) and rule["harden"],
                    "hardening requires a compatible hash rule")
    ids = {e["id"] for e in catalog["entries"] if e.get("hashes") and "authenticode" not in e}
    require(set(approved) <= ids, "cannot approve a missing or hashless product")


def encode(private, catalog, approved, sequence, now, version=FORMAT):
    validate(catalog, approved, version)
    payload = compact({"format": version, "sequence": sequence, "issued": now,
                       "expires": now + LIFETIME, "catalog": catalog, "approved": sorted(approved)})
    signature = private.sign(payload.encode())
    private.public_key().verify(signature, payload.encode())
    data = compact({"payload": payload, "signature": signature.hex()}) + "\n"
    require(len(data.encode()) <= 1024 * 1024, "signed catalog too large")
    return data


def previous(path, public_hex):
    if not path.exists():
        return None
    record = json.loads(path.read_bytes())
    public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex))

    feeds = {}
    for version, key in FORMATS.items():
        if key not in record:
            continue
        envelope = json.loads(record[key])
        public.verify(bytes.fromhex(envelope["signature"]), envelope["payload"].encode())
        data = json.loads(envelope["payload"])
        require(data["format"] == version and data["sequence"] > 0, "invalid saved catalog")
        validate(data["catalog"], data["approved"], version)
        feeds[version] = data
    require(feeds and list(feeds) == list(FORMATS)[:len(feeds)], "incomplete signing ledger")
    full = feeds[next(reversed(feeds))]
    for version, data in feeds.items():
        projected = project(full["catalog"], version)
        require(data == {**full, "format": version, "catalog": projected,
                         "approved": projected_approvals(projected, full["approved"])},
                "saved catalogs disagree")
    return record, full


def same_scope(rule, approved):
    return all(rule.get(k) == approved.get(k) for k in SCOPE)


def seed(catalog, baseline):
    # Migrate only the pre-reviewed v2.1.0 scopes, once, on the pinned initial tree.
    rules = {e["id"]: e for e in catalog["entries"]}
    result = set()
    for approved in baseline["entries"]:
        rule = rules.get(approved["id"])
        require(rule and "authenticode" not in rule and "harden" not in rule
                and rule.get("hashes") and same_scope(rule, approved),
                "approval scope differs from the original release")
        result.add(rule["id"])
    return result


def blob_ids(git, commit):
    result = {}
    for row in git("ls-tree", "-rz", commit, "library/entries").split(b"\0"):
        if not row:
            continue
        meta, name = row.split(b"\t", 1)
        mode, kind, blob = meta.split()
        match = re.fullmatch(rb"library/entries/([a-z0-9]+(?:-[a-z0-9]+)*)\.json", name)
        if mode in (b"100644", b"100755") and kind == b"blob" and match:
            result[match[1].decode()] = blob.decode()
    return result


def reviewed(git, api, remote, parent, head, catalog, allowed):
    # If multiple pushes arrived during a build, check the last change of EACH
    # product against the PR that actually introduced that version.
    git("fetch", "--quiet", "--no-tags", "--depth=65", remote, head)
    history = git("rev-list", "--first-parent", "--max-count=65", head).decode().splitlines()
    current = blob_ids(git, head)
    todo = {e["id"] for e in catalog["entries"] if e.get("hashes") and "authenticode" not in e}
    require(todo <= current.keys(), "catalog has no matching source")
    approved = set()
    for commit, before in zip(history, history[1:]):
        if not todo or commit == parent:
            break
        prior = blob_ids(git, before)
        changed = {k: current[k] for k in todo if prior.get(k) != current[k]}
        if changed:
            approved.update(approved_by_owner(api, commit, changed, OWNER))
            todo -= changed.keys()
    # Do not carry approval across rewritten or incomplete history.
    if parent in history:
        approved.update(todo.intersection(allowed))
    elif todo:
        print("Previous revision not in recent history. Unproven entries are detection only.")
    return approved


def persist(path, value):
    temp = path.with_suffix(".tmp")
    with temp.open("w", encoding="utf-8") as f:
        f.write(compact(value) + "\n")
        f.flush()
        os.fsync(f.fileno())
    temp.replace(path)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


# Operator-approved v2.1.7 migration. Only this tree pair, catalog digest
# and release qualify. Keep the existing deletion scopes byte-for-byte.
# Subsequent edits, including edits to these same paths, use PR reviews.
ACL_SOURCE = "62f8a15e1503d4b49aba459b423123c74ae300d3"
ACL_TARGET = "5d7fed843536d4b3372a56839f2b9d4ecbab20b6"
ACL_CATALOG = "0b862e90a66bc48a95435f63a436627e4cbe3c043ce7de7fb253206e0adf8145"


def initial_acls(last, raw):
    require(hashlib.sha256(raw).hexdigest() == ACL_CATALOG, "unexpected ACL snapshot")
    catalog = json.loads(raw)
    protected = {e["id"] for e in catalog["entries"] if e.get("harden")}
    require(protected == set(last["approved"]), "changed approved products")
    for e in catalog["entries"]:
        e.pop("harden", None)
    require(catalog == last["catalog"], "ACL migration changed detection or deletion rules")
    return protected


def prepare(path, cfg, state, head, entries, raw, git, api, remote):
    # raw is the output of the tested, pinned, offline Rust validator. Renewal
    # takes only locally authenticated data, never a remote generated file.
    pub = cfg["catalog_key"]
    require(git("show", head + ":rust/catalog-key.hex").decode().strip() == pub,
            "embedded key differs from configured key")
    old = previous(path, pub)
    now = int(time.time())
    record = {"head": head, "entries": entries}
    if not old:
        require(state.get("release") == "2.1.0" and "signed_format" not in state
                and entries == state["entries"] == cfg["baseline"],
                "missing signing ledger outside first migration")
        catalog = json.loads(raw)
        allowed = seed(catalog, json.loads(git("show", head + ":rust/approved.json")))
        sequence = 1
    else:
        saved, last = old
        require(FORMATS.get(state.get("signed_format", FORMAT)) in saved,
                "missing or downgraded signing ledger")
        require(now + 300 >= last["issued"], "signing clock moved backwards")
        sequence = last["sequence"] + 1
        if entries == saved["entries"]:
            catalog = last["catalog"]
            if raw is not None:
                require(catalog == json.loads(raw), "catalog changed without a source change")
            allowed = set(last["approved"])
            if now < last["issued"] + REFRESH:
                # Preserve all previously published bytes and checkpoints.
                record, sequence, now = saved, last["sequence"], last["issued"]
        else:
            require(raw is not None, "a library edit requires a validated build")
            catalog = json.loads(raw)
            parent = state["head"] if state["entries"] == saved["entries"] else saved["head"]
            # Compare the full signed scope before checking Git blob history.
            # Legacy projections cannot authorize a new hardening action.
            current = {e["id"]: e for e in catalog["entries"]}
            carried = [e["id"] for e in last["catalog"]["entries"] if e["id"] in last["approved"]
                       and e["id"] in current and same_scope(current[e["id"]], e)]
            if (state.get("release") == "2.1.6" and state.get("next_patch") == 7
                    and state["entries"] == saved["entries"] == ACL_SOURCE and entries == ACL_TARGET):
                allowed = initial_acls(last, raw)
            else:
                allowed = reviewed(git, api, remote, parent, head, catalog, carried)
    public_data = (compact(catalog) + "\n").encode()
    require(raw is None or raw == public_data, "inconsistent catalog serialization")
    missing = [v for v, key in FORMATS.items() if key not in record]
    if missing:
        validate(catalog, allowed, FORMAT_V7)
        private = credential(pub)
        for version in missing:
            projected = project(catalog, version)
            approvals = projected_approvals(projected, allowed)
            record[FORMATS[version]] = encode(private, projected, approvals, sequence, now, version)
        # Reserve all signatures before any network writes. A retry after a
        # crash or a format upgrade reuses every existing signed byte.
        persist(path, record)
        count = len(catalog["entries"]) + len(catalog.get("detections", []))
        print(f"Signed sequence {sequence}, {count} rules, {len(allowed)} reviewed products.")
    return public_data, *(record[k].encode() for k in FORMATS.values()), now
