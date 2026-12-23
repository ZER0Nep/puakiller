"""Sign validated detection data and the exact subset reviewed for deletion."""
import json
import os
from pathlib import Path
import re
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from reviews import approved_by_owner

FORMAT = "puakiller-library-v1"
FORMAT_V2 = "puakiller-library-v2"
DAY = 86400
LIFETIME = 30 * DAY
REFRESH = 14 * DAY
OWNER = 83472500
SCOPE = ("id", "label", "folders", "hashes", "hashFilename", "source")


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


def legacy_catalog(catalog):
    # Older readers reject unknown fields. Omit the entire detection rule,
    # never just its Authenticode requirement.
    entries = [e for e in catalog["entries"] if "authenticode" not in e]
    require(entries, "empty legacy catalog")
    return {**catalog, "entries": entries}


def encode(private, catalog, approved, sequence, now, version=FORMAT):
    require(version in (FORMAT, FORMAT_V2), "unknown catalog format")
    for rule in catalog["entries"]:
        if "authenticode" in rule:
            require(version == FORMAT_V2 and isinstance(rule["authenticode"], dict)
                    and not rule.get("hashes"), "invalid detection-only Authenticode rule")
    ids = {e["id"] for e in catalog["entries"] if e.get("hashes") and "authenticode" not in e}
    require(set(approved) <= ids, "cannot approve a missing or hashless product")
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

    def verified(key, version):
        envelope = json.loads(record[key])
        public.verify(bytes.fromhex(envelope["signature"]), envelope["payload"].encode())
        data = json.loads(envelope["payload"])
        require(data["format"] == version and data["sequence"] > 0, "invalid saved catalog")
        return data

    legacy = verified("envelope", FORMAT)
    if "envelope_v2" not in record:
        return record, legacy
    data = verified("envelope_v2", FORMAT_V2)
    require(legacy == {**data, "format": FORMAT, "catalog": legacy_catalog(data["catalog"])},
            "saved catalogs disagree")
    return record, data


def seed(catalog, baseline):
    # Migrate only the pre-reviewed v2.1.0 scopes, once, on the pinned initial tree.
    rules = {e["id"]: e for e in catalog["entries"]}
    result = set()
    for approved in baseline["entries"]:
        rule = rules.get(approved["id"])
        require(rule and "authenticode" not in rule and rule.get("hashes")
                and all(rule.get(k) == approved.get(k) for k in SCOPE),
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


def prepare(path, cfg, state, head, entries, raw, git, api, remote):
    # raw is the output of the tested, pinned, offline Rust validator. Renewal
    # takes only locally authenticated data, never a remote generated file.
    pub = cfg["catalog_key"]
    require(git("show", head + ":rust/catalog-key.hex").decode().strip() == pub,
            "embedded key differs from configured key")
    old = previous(path, pub)
    now = int(time.time())
    if not old:
        require(state.get("release") == "2.1.0" and entries == state["entries"] == cfg["baseline"],
                "missing signing ledger outside first migration")
        catalog = json.loads(raw)
        allowed = seed(catalog, json.loads(git("show", head + ":rust/approved.json")))
        sequence = 1
    else:
        record, last = old
        require(state.get("signed_format") != FORMAT_V2 or "envelope_v2" in record,
                "missing v2 signing ledger")
        require(now + 300 >= last["issued"], "signing clock moved backwards")
        sequence = last["sequence"] + 1
        if entries == record["entries"]:
            catalog = last["catalog"]
            if raw is not None:
                require(catalog == json.loads(raw), "catalog changed without a source change")
            allowed = set(last["approved"])
            if now < last["issued"] + REFRESH:
                # Upgrade a v1-only ledger without invalidating existing
                # checkpoints. A retry of either feed reuses both signatures.
                if "envelope_v2" not in record:
                    record["envelope_v2"] = encode(credential(pub), catalog, allowed,
                                                   last["sequence"], last["issued"], FORMAT_V2)
                    persist(path, record)
                return ((compact(catalog) + "\n").encode(), record["envelope"].encode(),
                        record["envelope_v2"].encode(), last["issued"])
        else:
            require(raw is not None, "a library edit requires a validated build")
            catalog = json.loads(raw)
            parent = state["head"] if state["entries"] == record["entries"] else record["head"]
            allowed = reviewed(git, api, remote, parent, head, catalog, last["approved"])
    public_data = (compact(catalog) + "\n").encode()
    require(raw is None or raw == public_data, "inconsistent catalog serialization")
    private = credential(pub)
    envelope_v2 = encode(private, catalog, allowed, sequence, now, FORMAT_V2)
    envelope = encode(private, legacy_catalog(catalog), allowed, sequence, now)
    # Reserve the exact signed bytes before any network writes. Retries reuse
    # these bytes, even after a crash between the catalog and release steps.
    persist(path, {"head": head, "entries": entries, "envelope": envelope, "envelope_v2": envelope_v2})
    print(f"Signed sequence {sequence}, {len(catalog['entries'])} rules, {len(allowed)} reviewed products.")
    return public_data, envelope.encode(), envelope_v2.encode(), now
