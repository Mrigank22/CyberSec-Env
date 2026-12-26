"""Build the Hugging Face release of the repository-level dataset.

    python scripts/build_hf_dataset.py            # -> data/hf_dataset/

The task files hold one JSON per *advisory*. OSV lists most vulnerabilities
twice (GHSA-... and PYSEC-...) and one commit can fix several advisories, so
this merges them into one row per distinct fix, keeping every advisory text.

Split is by fix-commit date, so `test` holds only the newest fixes.
"""

from __future__ import annotations

import collections
import json
import re
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "scripts")]

TASKS = ROOT / "cybersec_env" / "data" / "codebase_tasks"
OUT = ROOT / "data" / "hf_dataset"
LICENSE_CACHE = ROOT / "data" / "hf_licenses.json"
TEST_FROM = "2026-07-01"
LEVELS = ["LOW", "MODERATE", "HIGH", "CRITICAL"]
LICENSE_FILES = ["LICENSE", "LICENSE.txt", "LICENSE.md", "LICENSE.rst", "COPYING",
                 "COPYING.txt", "LICENCE", "License.txt", "license.txt", "LICENSE.TXT",
                 "LICENSE.MIT", "LICENSE-MIT", "LICENSE.APACHE", "COPYING.md"]
# Read by hand: dual-licensed, no licence file at the usual paths, or a file quoting a second licence.
LICENSE_BY_HAND = {
    "Pylons/webob": "MIT", "jaraco/jaraco.context": "MIT", "pydicom/pydicom": "MIT",
    "mvantellingen/python-zeep": "MIT", "roundup-tracker/roundup": "MIT",
    "biopython/biopython": "LicenseRef-Biopython",
    "jelmer/dulwich": "Apache-2.0 OR GPL-2.0-or-later",
    "ronf/asyncssh": "EPL-2.0 OR GPL-2.0-or-later",
    "theupdateframework/python-tuf": "MIT OR Apache-2.0",
}


def _instruction(package: str, cwes: list[str]) -> str:
    """Same wording as build_codebase_tasks._instruction, over the merged CWEs."""
    from build_codebase_tasks import _instruction as make
    return make({"package": package, "cwes": cwes})


def classify_license(text: str) -> str:
    """SPDX id from a licence file. GPL-family texts cite each other, so those
    are decided by whichever title appears first."""
    t = " ".join(text.split())
    low = t.lower()
    titles = {"AGPL-3.0": "gnu affero general public license",
              "LGPL": "gnu lesser general public license",
              "GPL": "gnu general public license"}
    pos = {k: low.find(v) for k, v in titles.items() if v in low[:1500]}
    if pos and "permission is hereby granted, free of charge" not in low[:1500]:
        fam = min(pos, key=pos.get)
        if fam == "AGPL-3.0":
            return fam
        v = re.search(r"version (\d(?:\.\d)?)", low)
        n = v.group(1) if v else "3"
        return f"{fam}-{n if '.' in n else n + '.0'}"
    if "business source license" in low:  # names its future licence, often Apache
        return "BUSL-1.1"
    if "apache license" in low and "version 2.0" in low:
        return "Apache-2.0"
    if "mozilla public license" in low and "2.0" in low:
        return "MPL-2.0"
    if "zope public license" in low:
        return "ZPL-2.1"
    if "redistribution and use in source and binary forms" in low:
        return "BSD-3-Clause" if re.search(r"neither the names? |may not be used to endorse", low) else "BSD-2-Clause"
    if "permission is hereby granted, free of charge" in low:
        return "MIT"
    if "permission to use, copy, modify, and" in low:
        return "ISC"
    if "this is free and unencumbered software" in low:
        return "Unlicense"
    return ""


def fetch_license(repo: str, commit: str) -> str:
    if repo in LICENSE_BY_HAND:
        return LICENSE_BY_HAND[repo]
    for name in LICENSE_FILES:
        url = f"https://raw.githubusercontent.com/{repo}/{commit}/{name}"
        try:
            with urllib.request.urlopen(url, timeout=30) as r:
                spdx = classify_license(r.read().decode("utf-8", "replace"))
        except urllib.error.HTTPError as e:
            if e.code == 404:
                continue
            raise
        if spdx:
            return spdx
    return ""


def merge(group: list[dict]) -> dict:
    # GHSA records carry the CWE and severity labels; PYSEC ones do not.
    group = sorted(group, key=lambda t: (not t["id"].startswith("GHSA"), t["id"]))
    t = group[0]
    advs = [x["reference"]["advisory"] for x in group]
    ids = sorted({i for x, a in zip(group, advs) for i in [x["id"], *x["aliases"], *a["aliases"]]})
    cwes = sorted({c for x in group for c in x["cwes"] if c != "unknown"},
                  key=lambda c: int(c.split("-")[1]))
    labels = [x["severity"] for x in group if x["severity"] in LEVELS]
    vectors = [x["severity"] for x in group if x["severity"].startswith("CVSS:")]
    # Two groups had one flaky member; keep only tests every run agreed on.
    f2p = set.intersection(*(set(x["f2p_tests"]) for x in group))
    p2p = set.intersection(*([set(x["p2p_tests"]) for x in group if x["p2p_tests"]] or [set()]))
    fix, prs = t["reference"]["fix_commit"], t["reference"]["pull_requests"]
    return {
        "id": t["id"],
        "repo": f'{t["repo"]["owner"]}/{t["repo"]["name"]}',
        "package": t["package"],
        "license": "",
        "fix_date": fix["committed_at"][:10],
        "severity": max(labels, key=LEVELS.index) if labels else None,
        "cvss_vector": vectors[0] if vectors else None,
        "cwes": cwes,
        "cve_ids": [i for i in ids if i.startswith("CVE-")],
        "advisory_ids": [i for i in ids if not i.startswith("CVE-")],
        "summary": next((x["summary"] for x in group if x["summary"]), ""),
        "instruction": _instruction(t["package"], cwes),
        "python": t["python"],
        "base_commit": t["base_commit"],
        "fix_commit": t["fix_commit"],
        "changed_source_files": t["changed_source_files"],
        "changed_test_files": t["changed_test_files"],
        "f2p_tests": sorted(f2p),
        "p2p_tests": sorted(p2p),
        "pip_freeze": t["pip_freeze"],
        "source_patch": t["source_patch"],
        "test_patch": t["test_patch"],
        "commit_message": fix["message"],
        "pull_requests": [{"url": p["url"], "title": p.get("title") or "", "body": p.get("body") or ""}
                          for p in prs],
        "advisories": [{"id": a["id"], "published": a["published"][:10],
                        "summary": a["summary"], "details": a["details"]} for a in advs],
    }


def build_rows() -> tuple[list[dict], int]:
    from cybersec_env.codebase.grader import CodebaseGrader

    tasks = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(TASKS.glob("*.json"))]
    # The rows drop python_requires, so `python` alone must pick the same image.
    py = CodebaseGrader()._py
    assert all(py(t) == t["python"] and t["test_files"] == t["changed_test_files"] for t in tasks)

    # Same repo + same source patch = same fix, including backports to a branch.
    groups = collections.defaultdict(list)
    for t in tasks:
        groups[(t["repo"]["url"].lower(), t["source_patch"])].append(t)
    rows = sorted((merge(g) for g in groups.values()), key=lambda r: (r["fix_date"], r["id"]))

    for r in rows:  # the only repo whose advisories disagree on casing
        r["repo"] = r["repo"].replace("berriai/", "BerriAI/")

    cache = json.loads(LICENSE_CACHE.read_text()) if LICENSE_CACHE.exists() else {}
    todo = {r["repo"]: r["base_commit"] for r in rows if not cache.get(r["repo"])}
    with ThreadPoolExecutor(14) as ex:
        cache.update(zip(todo, ex.map(fetch_license, todo, todo.values())))
    LICENSE_CACHE.parent.mkdir(exist_ok=True)
    LICENSE_CACHE.write_text(json.dumps(cache, indent=1, sort_keys=True))
    for r in rows:
        r["license"] = LICENSE_BY_HAND.get(r["repo"]) or cache[r["repo"]] or "unknown"
    return rows, len(tasks)


def check(rows: list[dict], n_tasks: int) -> None:
    assert len({r["id"] for r in rows}) == len(rows)
    assert len({(r["repo"].lower(), r["source_patch"]) for r in rows}) == len(rows)
    assert len({r["repo"] for r in rows}) == len({r["repo"].lower() for r in rows}), "repo casing differs"
    assert not [r["repo"] for r in rows if r["license"] == "unknown"]
    assert sum(len(r["advisories"]) for r in rows) == n_tasks, "an advisory was lost in the merge"
    for r in rows:
        assert r["f2p_tests"], r["id"]
        assert not set(r["f2p_tests"]) & set(r["p2p_tests"]), r["id"]
        assert r["source_patch"].startswith("diff --git") and r["test_patch"].startswith("diff --git"), r["id"]
        assert re.fullmatch(r"[0-9a-f]{40}", r["base_commit"]) and r["base_commit"] != r["fix_commit"]


CWE_NAMES = {
    "CWE-22": "Path traversal", "CWE-400": "Resource exhaustion", "CWE-918": "Server-side request forgery",
    "CWE-200": "Information exposure", "CWE-502": "Unsafe deserialization", "CWE-770": "Unbounded allocation",
    "CWE-94": "Code injection", "CWE-79": "Cross-site scripting", "CWE-59": "Symlink following",
    "CWE-184": "Incomplete denylist", "CWE-444": "HTTP request smuggling", "CWE-78": "OS command injection",
}


def charts(rows: list[dict]) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    ink, soft, blue, orange = "#191919", "#666666", "#257de0", "#f47230"
    plt.rcParams.update({"font.family": ["Segoe UI", "DejaVu Sans"], "font.size": 12, "text.color": ink,
                         "axes.edgecolor": "#c2c2c2", "xtick.color": soft, "ytick.color": ink})
    (OUT / "assets").mkdir(parents=True, exist_ok=True)

    def frame(title, sub, size):
        fig, ax = plt.subplots(figsize=size, dpi=200)
        ax.spines[["top", "right"]].set_visible(False)
        ax.tick_params(length=0)
        ax.set_axisbelow(True)
        fig.text(0.02, 0.95, title, fontsize=16, fontweight="bold", va="top")
        fig.text(0.02, 0.95 - 0.40 / size[1], sub, fontsize=11.5, color=soft, va="top")
        return fig, ax

    top = collections.Counter(c for r in rows for c in r["cwes"]).most_common(len(CWE_NAMES))[::-1]
    fig, ax = frame("Path traversal leads a long tail of weaknesses",
                    f"Tasks per CWE, top {len(top)} of {len({c for r in rows for c in r['cwes']})}. "
                    "A task can carry more than one.", (9, 5.6))
    ax.barh([f"{CWE_NAMES[c]}  ({c})" for c, _ in top], [n for _, n in top], color=blue, height=0.62)
    for i, (_, n) in enumerate(top):
        ax.text(n + 0.6, i, str(n), va="center", fontsize=11.5)
    ax.spines["bottom"].set_visible(False)
    ax.set_xticks([])
    fig.subplots_adjust(left=0.34, right=0.96, top=0.82, bottom=0.03)
    fig.savefig(OUT / "assets" / "weaknesses.png", facecolor="white")

    def bucket(r):
        return r["fix_date"][:4] if r["fix_date"] >= "2020" else "2014–19"
    names = sorted({bucket(r) for r in rows})
    tr, te = ([sum(bucket(r) == b and (r["fix_date"] >= TEST_FROM) == late for r in rows) for b in names]
              for late in (False, True))
    share = round(100 * sum(r["fix_date"] >= "2026" for r in rows) / len(rows))
    fig, ax = frame(f"{share}% of the fixes landed in 2026", "Tasks by year the fix was committed. "
                    "The test split is every fix from July 2026 on.", (9, 4.4))
    ax.bar(names, tr, color=blue, width=0.55, label="train")
    ax.bar(names, te, bottom=tr, color=orange, width=0.55, label="test", edgecolor="white", linewidth=1.5)
    for i, (a, b) in enumerate(zip(tr, te)):
        ax.text(i, a + b + 4, str(a + b), ha="center", fontsize=11.5)
        if b:
            ax.text(i + 0.32, a + b / 2, f"{b} test", va="center", fontsize=11.5)
            ax.text(i + 0.32, a / 2, f"{a} train", va="center", fontsize=11.5)
    ax.spines["left"].set_visible(False)
    ax.set_yticks([])
    ax.set_xlim(-0.5, len(names) - 0.1)
    ax.legend(frameon=False, loc="upper left", ncols=2)
    fig.subplots_adjust(left=0.02, right=0.97, top=0.77, bottom=0.09)
    fig.savefig(OUT / "assets" / "timeline.png", facecolor="white")


def main() -> None:
    from datasets import Dataset, Features, List, Value

    rows, n_tasks = build_rows()
    check(rows, n_tasks)
    s, ls = Value("string"), List(Value("string"))
    feats = Features({k: ls if isinstance(v, list) else s for k, v in rows[0].items()} | {
        "pull_requests": List({"url": s, "title": s, "body": s}),
        "advisories": List({"id": s, "published": s, "summary": s, "details": s})})
    splits = {"train": [r for r in rows if r["fix_date"] < TEST_FROM],
              "test": [r for r in rows if r["fix_date"] >= TEST_FROM]}
    (OUT / "data").mkdir(parents=True, exist_ok=True)
    for name, part in splits.items():
        Dataset.from_list(part, features=feats).to_parquet(OUT / "data" / f"{name}.parquet")
        print(f"{name}: {len(part)} rows, {len({r['repo'] for r in part})} repos")
    charts(rows)
    print(f"{n_tasks} advisory tasks -> {len(rows)} distinct fixes")


if __name__ == "__main__":
    main()
