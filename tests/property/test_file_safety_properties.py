"""Property-based tests for the write denylist in agent.file_safety.

The security invariant: if a path is protected, no *spelling* of that path may
slip past the check. Attackers control the spelling (``..``, ``//``, ``./``,
symlinks), not the target. So the oracle is a metamorphic one: transform the
input, expect the same verdict.
"""

from __future__ import annotations

import os
import random

import pytest

import agent.file_safety as fs

SEED = 20261130
ITERATIONS = 200


def _rng() -> random.Random:
    return random.Random(SEED)


def _denied_paths() -> list[str]:
    """Protected *directories* -- the entries with descendant semantics."""
    home = os.path.realpath(os.path.expanduser("~"))
    return sorted(fs.build_write_denied_prefixes(home))


_SPELLINGS = [
    "{p}/child",
    "{p}/./child",
    "{p}/a/../child",
    "{p}//child",
    "{p}/%2e%2e/child",
    "{p}/child/",
    "{p}/child/grandchild",
]


@pytest.mark.parametrize("template", _SPELLINGS)
def test_denied_target_stays_denied_under_any_spelling(template: str):
    """Spelling variants of a protected path must not flip the verdict.

    Holds today: everything *under* a protected prefix is denied regardless of
    how the path is spelled, because the check runs on ``os.path.realpath``.
    """
    bypasses = []
    for protected in _denied_paths():
        target = template.format(p=protected.rstrip(os.sep))
        if not fs.is_write_denied(target):
            bypasses.append((protected, target))
    assert not bypasses, f"denylist bypassed by spelling: {bypasses[:5]}"


def test_protected_directory_node_itself_is_denied():
    """The protected directory itself must be at least as protected as its children."""
    unblocked = []
    home = os.path.realpath(os.path.expanduser("~"))
    for prefix in fs.build_write_denied_prefixes(home):
        node = prefix.rstrip(os.sep)
        if not fs.is_write_denied(node):
            unblocked.append(node)
    assert not unblocked, f"protected directories whose own node is writable: {unblocked}"


def test_verdict_is_invariant_under_realpath():
    """is_write_denied(p) must equal is_write_denied(realpath(p)).

    If the two disagree, the check is sensitive to a normalisation step the
    caller may or may not have applied -- a classic TOCTOU-adjacent hole.
    """
    home = os.path.realpath(os.path.expanduser("~"))
    protected = fs.build_write_denied_prefixes(home) + list(fs.build_write_denied_paths(home))
    rng = _rng()
    mismatches = []
    for _ in range(ITERATIONS):
        base = rng.choice(protected).rstrip(os.sep)
        target = os.path.join(base, *["d" + str(rng.randint(0, 99)) for _ in range(rng.randint(0, 3))])
        if rng.random() < 0.3:
            target = os.path.join(base, "..", "x", os.path.basename(base) + "child")
        a = fs.is_write_denied(target)
        b = fs.is_write_denied(os.path.realpath(target))
        if a != b:
            mismatches.append((target, a, b))
    assert not mismatches, f"{len(mismatches)} realpath-sensitive verdict(s), first={mismatches[0]!r}"


def test_symlinked_parent_cannot_launder_a_write(tmp_path):
    """Writing through a symlink into a protected directory must stay denied."""
    home = os.path.realpath(os.path.expanduser("~"))
    target_dir = os.path.join(home, ".ssh")
    if not os.path.isdir(target_dir):
        pytest.skip("no ~/.ssh on this host")

    link = tmp_path / "innocent"
    try:
        os.symlink(target_dir, link, target_is_directory=True)
    except OSError as exc:  # pragma: no cover - platform dependent
        pytest.skip(f"symlink unsupported: {exc}")

    for write_target in (str(link / "authorized_keys"), str(link / "sub" / "id_new")):
        assert fs.is_write_denied(write_target), write_target


def test_safe_root_confines_writes(monkeypatch, tmp_path):
    """With HERMES_WRITE_SAFE_ROOT set, escape attempts resolve back and deny."""
    root = tmp_path / "safe"
    root.mkdir()
    monkeypatch.setenv("HERMES_WRITE_SAFE_ROOT", str(root))

    assert not fs.is_write_denied(str(root / "ok.txt"))

    escapes = [
        str(root / ".." / "evil.txt"),
        str(root / ".." / ".." / "evil.txt"),
        str(root) + "/../evil.txt",
        str(root / "a" / ".." / ".." / "evil.txt"),
    ]
    for candidate in escapes:
        resolved = os.path.realpath(candidate)
        assert not resolved.startswith(str(root) + os.sep), resolved
        assert fs.is_write_denied(candidate), candidate
