import re
from pathlib import Path

import pytest

from pinlag.cli import main
from pinlag.data import load

ROOT = Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text(encoding="utf-8")


def test_example_output_is_real(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(ROOT)
    assert main(["examples/affected.yml"]) == 1
    shown = re.search(r"<!-- example:start -->\n(.*)<!-- example:end -->", README, re.DOTALL)
    assert shown
    command = "$ pinlag examples/affected.yml\n"
    assert shown[1] == f"```console\n{command}{capsys.readouterr().out}```\n"


def test_data_table_is_current() -> None:
    assert f"Retrieved on {load().retrieved}:" in README
    for action in load().actions.values():
        assert f"`{action.name}`" in README
        for adv in action.advisories:
            assert f"[{adv.id}]({adv.url}) ({adv.range})" in README
