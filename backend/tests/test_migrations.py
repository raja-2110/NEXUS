import os
import subprocess
import sys
from pathlib import Path


def test_alembic_upgrade_and_downgrade(tmp_path):
    database = tmp_path / "migration.db"
    env = os.environ.copy()
    env["NEXUS_DATABASE_URL"] = f"sqlite:///{database}"
    root = Path(__file__).resolve().parents[2]
    inherited_pythonpath = env.get("PYTHONPATH")
    env["PYTHONPATH"] = os.pathsep.join(
        part for part in (str(root), inherited_pythonpath) if part
    )

    upgrade = subprocess.run(
        [
            sys.executable,
            "-c",
            "from alembic.config import Config; from alembic import command; "
            f"command.upgrade(Config({str(root / 'alembic.ini')!r}), 'head')",
        ],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
    )
    assert upgrade.returncode == 0, upgrade.stderr
    assert database.exists()

    downgrade = subprocess.run(
        [
            sys.executable,
            "-c",
            "from alembic.config import Config; from alembic import command; "
            f"command.downgrade(Config({str(root / 'alembic.ini')!r}), 'base')",
        ],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
    )
    assert downgrade.returncode == 0, downgrade.stderr
