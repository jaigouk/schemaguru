"""Supply chain (security wave 2, S6.1-S6.3): CI runs only code it has pinned.

Every ``uses:`` in ``.github/workflows/*.yml`` names an action by its full 40-hex commit SHA,
with the tag it came from as a trailing comment (``@<sha>  # v4.4.0``); a tag or a branch can be
moved under us, a commit cannot. Local actions (``./x``) are exempt; ``docker://`` images must
be pinned by digest (``docker://<image>@sha256:<64 hex>``), since an image tag moves too.
``ci.yml`` audits the dev environment with ``pip-audit``, and Dependabot keeps the pins current.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
SHA = re.compile(r"[0-9a-f]{40}")
DOCKER = re.compile(r"docker://[^@\s]+@sha256:[0-9a-f]{64}")
PINNED_LINE = re.compile(r"^\s*(?:-\s+)?uses:\s*([\"']?)\S+@[0-9a-f]{40}\1\s+#\s*v\d")
USES_LINE = re.compile(r"^\s*(?:-\s+)?uses:\s*[\"']?([^\s\"']+)")


def _uses(text: str) -> list[str]:
    jobs = (yaml.safe_load(text) or {}).get("jobs") or {}
    refs = []
    for job in jobs.values():
        if "uses" in job:  # a reusable workflow
            refs.append(str(job["uses"]))
        refs += [str(s["uses"]) for s in job.get("steps", []) if "uses" in s]
    return refs


def _unpinned(text: str) -> list[str]:
    bad = []
    for ref in _uses(text):
        if ref.startswith("./"):
            continue
        if ref.startswith("docker://"):
            if not DOCKER.fullmatch(ref):
                bad.append(ref)
            continue
        _, at, version = ref.rpartition("@")
        if not at or not SHA.fullmatch(version):
            bad.append(ref)
    return bad


def _untagged(text: str) -> list[str]:
    return [
        line.strip()
        for line in text.splitlines()
        if (m := USES_LINE.match(line))
        and not m.group(1).startswith(("./", "docker://"))
        and not PINNED_LINE.match(line)
    ]


def _steps(*uses: str) -> str:
    body = "".join(f"      - uses: {u}\n" for u in uses)
    return f"jobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n{body}"


GOOD = "actions/checkout@11d5960a326750d5838078e36cf38b85af677262  # v4.4.0"


def test_every_workflow_action_is_pinned_to_a_commit_sha() -> None:
    bad = {p.name: _unpinned(p.read_text("utf-8")) for p in WORKFLOWS}
    assert {k: v for k, v in bad.items() if v} == {}


def test_every_pin_names_its_tag() -> None:
    bad = {p.name: _untagged(p.read_text("utf-8")) for p in WORKFLOWS}
    assert {k: v for k, v in bad.items() if v} == {}


def test_the_scan_is_not_vacuous() -> None:
    assert len(WORKFLOWS) >= 6
    assert sum(len(_uses(p.read_text("utf-8"))) for p in WORKFLOWS) >= 30


def test_tags_branches_and_short_shas_are_refused() -> None:
    sha = "11d5960a326750d5838078e36cf38b85af677262"
    for ref in (
        "actions/checkout@v4",
        "pypa/gh-action-pypi-publish@release/v1",
        "actions/checkout@11d5960",
        f"actions/checkout@{sha.upper()}",
        f"actions/checkout@{sha[:-1]}",
        "actions/checkout",
    ):
        assert _unpinned(_steps(ref)) == [ref], ref
    reusable = "jobs:\n  r:\n    uses: org/repo/.github/workflows/x.yml@main\n"
    assert _unpinned(reusable) == ["org/repo/.github/workflows/x.yml@main"]


DIGEST = "0123456789abcdef" * 4


def test_local_docker_digest_and_pinned_actions_pass() -> None:
    text = _steps("./local-action", f"docker://alpine@sha256:{DIGEST}", GOOD)
    assert _unpinned(text) == []
    assert _untagged(text) == []
    assert _unpinned("name: x\non: push\n") == []


def test_docker_images_without_a_digest_are_refused() -> None:
    for ref in (
        "docker://alpine:3.20",
        "docker://alpine",
        "docker://ghcr.io/org/img:latest",
        f"docker://alpine@sha256:{DIGEST[:-1]}",
        f"docker://alpine@sha256:{DIGEST.upper()}",
        f"docker://alpine@sha512:{DIGEST}",
    ):
        assert _unpinned(_steps(ref)) == [ref], ref


def test_a_quoted_pin_with_its_tag_passes() -> None:
    sha = "11d5960a326750d5838078e36cf38b85af677262"
    for q in ('"', "'"):
        text = _steps(f"{q}a/b@{sha}{q}  # v1.2.3", f"{q}./local-action{q}")
        assert _unpinned(text) == [], q
        assert _untagged(text) == [], q


def test_a_mismatched_quote_is_refused() -> None:
    sha = "11d5960a326750d5838078e36cf38b85af677262"
    assert _untagged(_steps(f"\"a/b@{sha}'  # v1.2.3")) != []


def test_a_pin_without_its_tag_comment_is_refused() -> None:
    bare = "actions/checkout@11d5960a326750d5838078e36cf38b85af677262"
    assert _untagged(_steps(bare)) == [f"- uses: {bare}"]
    assert _untagged(_steps(bare + "  # pinned")) != []


def _ci_jobs() -> dict[str, Any]:
    jobs = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text("utf-8"))["jobs"]
    assert isinstance(jobs, dict)
    return jobs


def test_ci_audits_the_dev_environment() -> None:
    job = _ci_jobs()["pip-audit"]
    runs = [str(s.get("run", "")) for s in job["steps"]]
    assert any(r.startswith('pip install -e ".[dev]"') and "pip-audit" in r for r in runs)
    assert any(r.startswith("pip-audit") for r in runs)
    assert job.get("continue-on-error") is True  # first run; make blocking after triage


def _ecosystems(text: str) -> set[str]:
    updates = (yaml.safe_load(text) or {}).get("updates") or []
    return {str(u.get("package-ecosystem")) for u in updates if isinstance(u, dict)}


def test_dependabot_keeps_the_action_pins_current() -> None:
    path = ROOT / ".github" / "dependabot.yml"
    assert path.is_file()
    ecosystems = _ecosystems(path.read_text("utf-8"))
    assert "github-actions" in ecosystems
    assert "pip" not in ecosystems  # no lock file: it would only bump pyproject ranges


def test_the_dependabot_check_sees_a_missing_ecosystem() -> None:
    assert _ecosystems("version: 2\nupdates:\n  - package-ecosystem: pip\n") == {"pip"}
    assert _ecosystems("version: 2\n") == set()
