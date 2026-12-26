"""Codebase (repository-level) security-repair track.

Each task is a real PyPI advisory turned into a SWE-bench-shaped problem: the
model sees a repository at the vulnerable commit plus a regression test that
describes the required secure behaviour, and must patch the *source* so the
test passes without breaking the existing tests. Grading runs the tests in a
Docker container with no network. The candidate's code runs inside the pytest
process there, so a hostile patch could try to forge a pass (REPORT.md §8.5).

See :mod:`cybersec_env.codebase.grader`.
"""

from .grader import (
    CodebaseResult,
    CodebaseGrader,
    sanitize_patch,
)

__all__ = ["CodebaseResult", "CodebaseGrader", "sanitize_patch"]
