"""Skills Hermes loads from skills/ (mounted at /opt/jarvis/skills): well-formed, and every one SOUL.md names exists."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")
HERMES = Path(__file__).resolve().parents[1]
SKILLS = HERMES / "skills"
CONFIG = yaml.safe_load((HERMES / "config.yaml").read_text())


def _frontmatter(path: Path) -> dict:
    text = path.read_text()
    assert text.startswith("---\n"), f"{path}: no YAML front matter"
    return yaml.safe_load(text.split("---\n", 2)[1])


def _skill_dirs() -> list[Path]:
    return sorted(p for p in SKILLS.iterdir() if p.is_dir() and p.name != "__pycache__")


def test_skills_dir_is_the_one_hermes_reads():
    assert CONFIG["skills"]["external_dirs"] == ["/opt/jarvis/skills"]
    assert "skills" in CONFIG["platform_toolsets"]["slack"]


@pytest.mark.parametrize("skill", _skill_dirs(), ids=lambda p: p.name)
def test_skill_is_well_formed(skill: Path):
    fm = _frontmatter(skill / "SKILL.md")
    assert fm["name"] == skill.name
    assert re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", fm["name"])
    assert isinstance(fm["description"], str) and 50 <= len(fm["description"]) <= 1024


def test_skills_named_in_soul_exist():
    soul = (HERMES / "SOUL.md").read_text()
    named = set(re.findall(r"`([a-z0-9-]+)` skill", soul))
    assert named, "SOUL.md names no skill"
    assert named <= {p.name for p in _skill_dirs()}
