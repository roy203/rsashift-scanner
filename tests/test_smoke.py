from typer.testing import CliRunner

import rsashift
from rsashift.cli import app


def test_version_attribute() -> None:
    assert isinstance(rsashift.__version__, str) and rsashift.__version__


def test_version_option() -> None:
    result = CliRunner().invoke(app, ["--version"])
    assert result.exit_code == 0
    assert rsashift.__version__ in result.stdout
