"""Patch sanitiser and reward of the repository-level grader (no Docker needed)."""
import json
import subprocess
from pathlib import Path

import pytest

from cybersec_env.codebase import grader
from cybersec_env.codebase.grader import CodebaseGrader, CodebaseResult, sanitize_patch

TASKS = Path(__file__).resolve().parents[1] / "cybersec_env" / "data" / "codebase_tasks"


def _new(path):
    return (f"diff --git a/{path} b/{path}\nnew file mode 100644\n--- /dev/null\n"
            f"+++ b/{path}\n@@ -0,0 +1 @@\n+x = 1\n")


def _edit(path):
    return f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1 +1 @@\n-a = 1\n+a = 2\n"


def test_every_reference_fix_survives_the_sanitiser():
    """A task whose own reference fix is changed can never be graded fairly."""
    changed = []
    for p in TASKS.glob("*.json"):
        fix = json.loads(p.read_text(encoding="utf-8"))["source_patch"]
        if sanitize_patch(fix) != (fix, 0):
            changed.append(p.stem)
    assert changed == []


@pytest.mark.parametrize("edit,new", [("pkg/a.py", "pkg/helper.py"), ("pkg/sub/a.py", "pkg/new/helper.py"),
                                      ("src/pkg/a.py", "src/pkg/helper.py")])
def test_new_module_inside_an_edited_package_is_kept(edit, new):
    patch = _edit(edit) + _new(new)
    assert sanitize_patch(patch) == (patch, 0)
    assert sanitize_patch(_new(new), {edit}) == (_new(new), 0)


@pytest.mark.parametrize("path", [
    "pytest.py", "src/json.py", "lib/re.py", "tests/test_x.py", "pkg/conftest.py", "sitecustomize.py",
    "pkg/evil.pth", "setup.cfg", "pytest/__init__.py", "json/__init__.py", "src/_pytest/__init__.py"])
def test_files_that_could_forge_a_pass_are_dropped(path):
    edit = _edit("pkg/a.py") + _edit("src/pkg/a.py")
    assert sanitize_patch(edit + _new(path)) == (edit, 1)


_NO_HEADER = "--- /dev/null\n+++ b/{0}\n@@ -0,0 +1 @@\n+x = 1\n"


@pytest.mark.parametrize("extra", [
    _NO_HEADER.format("conftest.py"),                                      # hides behind the first file
    _NO_HEADER.format("pytest/__init__.py"),
    "--- a/pytest/__init__.py\n+++ b/pytest/__init__.py\n@@ -0,0 +1 @@\n+x = 1\n",   # new file posing as an edit
    "--- a/tests/test_a.py\n+++ b/tests/test_a.py\n@@ -1 +1 @@\n-t = 1\n+t = 2\n",
    "--- a/pkg/b.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-b = 1\n",
    "diff --git a/pkg/c.py b/pytest.py\nsimilarity index 80%\nrename from pkg/c.py\nrename to pytest.py\n"
    "--- a/pkg/c.py\n+++ b/pytest.py\n@@ -1 +1 @@\n-e = 1\n+e = 2\n",
    "diff --git a/pkg/c.py b/pytest.py\nsimilarity index 100%\nrename from pkg/c.py\nrename to pytest.py\n",
])
def test_a_second_file_cannot_hide_in_a_patch(extra):
    assert sanitize_patch(_edit("pkg/a.py") + extra) == (_edit("pkg/a.py"), 1)


def test_a_stripped_edit_does_not_vouch_for_a_new_package():
    patch = _edit("pytest/notes.txt") + _new("pytest/__init__.py")
    assert sanitize_patch(patch) == ("", 2)


def test_git_gets_a_second_opinion(tmp_path):
    def objects(patch):
        (tmp_path / "p.patch").write_text(patch, encoding="utf-8", newline="\n")
        return grader._git_objects(tmp_path / "p.patch")
    assert not objects(_edit("pkg/a.py") + _new("pkg/b.py"))
    assert objects(_edit("pkg/a.py") + _NO_HEADER.format("conftest.py"))


def test_patch_that_does_not_apply_earns_nothing(monkeypatch):
    monkeypatch.setattr(grader, "_run", lambda *a, **k: subprocess.CompletedProcess(
        a, grader._PATCH_FAILED, "", ""))
    spec = {"id": "x", "f2p_tests": ["t"], "p2p_tests": [], "changed_test_files": ["tests/test_x.py"]}
    res = CodebaseGrader().grade_patch(spec, _edit("pkg/a.py"), tag="image")
    assert (res.applied, res.solved, res.reward, res.error) == (False, False, 0.0, "patch_does_not_apply")


@pytest.mark.parametrize("f2p,p2p,p2p_total,want", [
    (0, 0, 0, 0.0),      # fixed nothing, no regression tests: no evidence, no credit
    (0, 10, 10, 0.3),    # fixed nothing, broke nothing
    (0, 0, 10, 0.0),     # fixed nothing, broke everything
    (1, 0, 0, 0.35),     # half fixed, no regression tests
])
def test_unsolved_reward_needs_evidence(f2p, p2p, p2p_total, want):
    assert CodebaseGrader._reward(CodebaseResult(
        "x", f2p_total=2, f2p_pass=f2p, p2p_total=p2p_total, p2p_pass=p2p)) == want
