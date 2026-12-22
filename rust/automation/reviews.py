"""Attest only the changed rule blobs in a reviewed merge to main."""
from datetime import datetime
import re


_SHA = re.compile("[0-9a-f]{40}")
_ID = re.compile("[a-z0-9]+(?:-[a-z0-9]+)*")


def _rows(api, path):
    rows = []
    for page in range(1, 31):
        batch = api(f"{path}?per_page=100&page={page}")
        if not isinstance(batch, list) or len(batch) > 100:
            raise ValueError("Invalid GitHub page")
        rows.extend(batch)
        if len(batch) < 100:
            return rows
    return []  # Never authorize against a partial list.


def _merge(pr, number, head):
    base = pr["base"]
    repo = base["repo"]
    if (pr["number"] == number and pr["merged"] is True and pr["state"] == "closed"
            and pr["merge_commit_sha"] == head and base["ref"] == "main"
            and type(repo["id"]) is int and repo["id"] == 1265912267
            and repo["full_name"] == "TOTH-INC/puakiller"
            and _SHA.fullmatch(pr["head"]["sha"])):
        return pr["head"]["sha"], pr["merged_at"], pr["changed_files"]


def _approved(reviews, owner_id, reviewed, merged_at):
    # GitHub lists reviews chronologically. A dismissal cannot revive an
    # earlier approval, and ordinary comments do not change a decision.
    for review in reversed(reviews):
        user = review["user"] or {}
        if type(user.get("id")) is not int or user["id"] != owner_id:
            continue
        if review["state"] in ("COMMENTED", "PENDING"):
            continue
        return (review["state"] == "APPROVED" and review["commit_id"] == reviewed
                and datetime.fromisoformat(review["submitted_at"]) <= datetime.fromisoformat(merged_at))
    return False


def approved_by_owner(api, head, changed, owner_id) -> set[str]:
    """Return IDs approved at this merge. Propagate API failures for retry."""
    if (not changed or type(owner_id) is not int or owner_id <= 0 or not _SHA.fullmatch(head)
            or not all(len(k) <= 64 and _ID.fullmatch(k) and _SHA.fullmatch(v)
                       for k, v in changed.items())):
        return set()
    matches = [p["number"] for p in _rows(api, f"commits/{head}/pulls")
               if p["merge_commit_sha"] == head]
    if len(matches) != 1 or type(matches[0]) is not int or matches[0] <= 0:
        return set()
    number = matches[0]
    path = f"pulls/{number}"
    merge = _merge(api(path), number, head)
    if not merge:
        return set()
    reviewed, merged_at, count = merge
    if not _approved(_rows(api, path + "/reviews"), owner_id, reviewed, merged_at):
        return set()
    # The PR files endpoint describes the reviewed head, including forks.
    # Check that snapshot on both sides of pagination. Never follow fork URLs.
    files = _rows(api, path + "/files")
    if len(files) != count or _merge(api(path), number, head) != merge:
        return set()
    expected = {f"library/entries/{key}.json": key for key in changed}
    if len({f["filename"] for f in files}) != len(files):
        return set()
    return {key for f in files if (key := expected.get(f["filename"])) is not None
            and f["status"] in ("added", "modified") and f["sha"] == changed[key]}
