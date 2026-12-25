"""Contract tests for how the CI workflows install Poetry.

Every job that runs Poetry gets it from the local install-poetry action,
which installs one hash-pinned requirements file. The venv cache keys
repeat that file's Poetry version as a literal, because Renovate finds it
there with a regex, so nothing but these tests keeps the two equal.
"""

from __future__ import annotations

import json
import re
import shlex
from pathlib import Path
from typing import Any, Final

import pytest
import yaml

pytestmark = pytest.mark.unit

_ROOT: Final[Path] = Path(__file__).resolve().parents[1]
_WORKFLOWS_DIR: Final[Path] = _ROOT / ".github" / "workflows"
_ACTIONS_DIR: Final[Path] = _ROOT / ".github" / "actions"
_ACTION: Final[str] = ".github/actions/install-poetry"
_REQUIREMENTS: Final[str] = "poetry-requirements.txt"

_REMOTE_ACTION: Final[str] = "snok/install-poetry"
_INSTALLER_HOST: Final[str] = "install.python-poetry.org"
_PIP_INSTALLS_POETRY: Final[re.Pattern[str]] = re.compile(
    r"""\bpipx?[\d.]*["']?[ \t]+install\b[^\n;&|]*?[ \t"']poetry(?![\w.-])"""
)
_RUNS_POETRY: Final[re.Pattern[str]] = re.compile(r"(?<![\w./-])poetry(?![\w.=-])")

_POETRY_JOBS: Final[set[str]] = {
    "test.yml:lint",
    "test.yml:test",
    "cross-repo-validate.yml:validate-downstream",
}
_VENV_CACHE_JOBS: Final[set[str]] = {"test.yml:lint", "test.yml:test"}

Step = dict[str, Any]


def _load(path: Path) -> dict[str, Any]:
    parsed = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(parsed, dict), path
    return parsed


def _workflow_jobs() -> dict[str, list[Step]]:
    """Steps of every workflow job, keyed ``<file>:<job id>``."""
    return {
        f"{path.name}:{job_id}": job.get("steps", [])
        for path in sorted(_WORKFLOWS_DIR.glob("*.y*ml"))
        for job_id, job in _load(path)["jobs"].items()
    }


def _local_actions() -> dict[str, list[Step]]:
    return {
        str(path.relative_to(_ROOT)): _load(path)["runs"].get("steps", [])
        for path in sorted(_ACTIONS_DIR.rglob("action.y*ml"))
    }


def _command(step: Step) -> str:
    """The step's script with backslash continuations joined."""
    return re.sub(r"\\\n\s*", " ", str(step.get("run", "")))


def _uses(step: Step) -> str:
    return str(step.get("uses", ""))


def _installs_poetry_another_way(step: Step) -> bool:
    command = _command(step)
    return (
        _uses(step).startswith(_REMOTE_ACTION)
        or _INSTALLER_HOST in command
        or _PIP_INSTALLS_POETRY.search(command) is not None
    )


def _poetry_jobs() -> dict[str, list[Step]]:
    return {
        where: steps
        for where, steps in _workflow_jobs().items()
        if any(_RUNS_POETRY.search(_command(step)) for step in steps)
    }


def _venv_cache_steps() -> dict[str, Step]:
    return {
        where: step
        for where, steps in _workflow_jobs().items()
        for step in steps
        if _uses(step).startswith("actions/cache")
        and str(step.get("with", {}).get("key", "")).startswith("venv-")
    }


def _own_checkout_index(steps: list[Step]) -> int:
    """Position of the checkout of this repo, the one naming no repository."""
    return next(
        i
        for i, step in enumerate(steps)
        if _uses(step).startswith("actions/checkout@") and "repository" not in step.get("with", {})
    )


def _install_step_index(steps: list[Step]) -> int:
    """Position of the local install step, addressed under this repo's checkout path."""
    checkout = steps[_own_checkout_index(steps)]
    prefix = checkout.get("with", {}).get("path")
    expected = f"./{prefix}/{_ACTION}" if prefix else f"./{_ACTION}"
    positions = [i for i, step in enumerate(steps) if _uses(step) == expected]
    assert len(positions) == 1, f"expected one step using {expected}, found {len(positions)}"
    return positions[0]


def _pinned_poetry_version() -> str:
    text = (_ROOT / _ACTION / _REQUIREMENTS).read_text(encoding="utf-8")
    pins = re.findall(r"^poetry==(\S+)", text, flags=re.MULTILINE)
    assert len(pins) == 1, f"expected one poetry pin, found {pins}"
    return str(pins[0])


def _renovate_cache_key_regex() -> re.Pattern[str]:
    config = json.loads((_ROOT / "renovate.json").read_text(encoding="utf-8"))
    strings = [
        s
        for manager in config["customManagers"]
        for s in manager["matchStrings"]
        if s.startswith("key:")
    ]
    assert len(strings) == 1, f"expected one cache-key matchString, found {strings}"
    # Renovate uses JavaScript named groups, `(?<name>...)`.
    return re.compile(strings[0].replace("(?<", "(?P<"))


def test_scan_finds_every_poetry_job_cache_and_action() -> None:
    """Positive control: an empty scan would pass the tests below."""
    assert set(_poetry_jobs()) == _POETRY_JOBS
    assert set(_venv_cache_steps()) == _VENV_CACHE_JOBS
    assert f"{_ACTION}/action.yml" in _local_actions()


@pytest.mark.parametrize(
    "step",
    [
        pytest.param({"uses": f"{_REMOTE_ACTION}@v1"}, id="remote-action"),
        pytest.param({"run": f"curl -sSL https://{_INSTALLER_HOST} | python3 -"}, id="script"),
        pytest.param({"run": "pip install poetry==2.4.1"}, id="pip-pinned"),
        pytest.param({"run": "python -m pip install -q 'poetry'"}, id="pip-quoted"),
        pytest.param({"run": "pip install \\\n  --quiet \\\n  poetry"}, id="pip-continued"),
        pytest.param({"run": "pipx install poetry"}, id="pipx"),
    ],
)
def test_other_ways_to_install_poetry_are_recognised(step: Step) -> None:
    assert _installs_poetry_another_way(step)


@pytest.mark.parametrize(
    "command",
    [
        "pip install -r poetry-requirements.txt",
        "pip install poetry-core",
        "pip install build && poetry install",
        "pip install build\npoetry install",
    ],
)
def test_other_pip_installs_are_not_mistaken_for_poetry(command: str) -> None:
    assert not _installs_poetry_another_way({"run": command})


@pytest.mark.parametrize(
    ("where", "steps"),
    [pytest.param(w, s, id=w) for w, s in {**_workflow_jobs(), **_local_actions()}.items()],
)
def test_poetry_is_installed_only_by_the_local_action(where: str, steps: list[Step]) -> None:
    offenders = [step for step in steps if _installs_poetry_another_way(step)]

    assert not offenders, f"{where} installs Poetry without the local action: {offenders}"


@pytest.mark.parametrize("where", sorted(_POETRY_JOBS))
def test_poetry_job_installs_it_after_python_and_before_use(where: str) -> None:
    # Arrange
    steps = _workflow_jobs()[where]

    # Act
    checkout = _own_checkout_index(steps)
    setup_python = next(
        i for i, step in enumerate(steps) if _uses(step).startswith("actions/setup-python@")
    )
    install = _install_step_index(steps)
    first_use = next(i for i, step in enumerate(steps) if _RUNS_POETRY.search(_command(step)))

    # Assert
    assert checkout < install, f"{where}: the action is not checked out yet"
    assert setup_python < install < first_use, where


def test_action_installs_only_hash_pinned_wheels_from_the_requirements_file() -> None:
    # Arrange
    lines = [
        line
        for step in _local_actions()[f"{_ACTION}/action.yml"]
        for line in _command(step).splitlines()
        if "pip" in line and " install " in line
    ]
    assert len(lines) == 1, f"expected one pip install, found {lines}"

    # Act
    argv = shlex.split(lines[0])

    # Assert
    assert "--require-hashes" in argv
    assert "--only-binary=:all:" in argv
    assert argv[argv.index("-r") + 1] == f"$GITHUB_ACTION_PATH/{_REQUIREMENTS}"


@pytest.mark.parametrize("where", sorted(_VENV_CACHE_JOBS))
def test_venv_cache_key_carries_the_pinned_poetry_version(where: str) -> None:
    key = _venv_cache_steps()[where]["with"]["key"]

    match = _renovate_cache_key_regex().search(f"key: {key}\n")

    assert match is not None, f"{where}: Renovate cannot see the Poetry version in {key!r}"
    assert match.group("currentValue") == _pinned_poetry_version(), where


@pytest.mark.parametrize("where", sorted(_VENV_CACHE_JOBS))
def test_job_caching_dot_venv_creates_the_venv_there(where: str) -> None:
    """A venv created elsewhere would leave the cached path empty."""
    steps = _workflow_jobs()[where]

    install = steps[_install_step_index(steps)]

    assert _venv_cache_steps()[where]["with"]["path"] == ".venv"
    assert install.get("with", {}).get("virtualenvs-in-project") == "true"
