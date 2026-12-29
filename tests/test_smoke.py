"""Test fumée de la phase 0."""

from typer.testing import CliRunner

import aiids
from aiids.cli import app


def test_version() -> None:
    assert aiids.__version__
    result = CliRunner().invoke(app, ["version"])
    assert result.exit_code == 0
    assert aiids.__version__ in result.stdout
