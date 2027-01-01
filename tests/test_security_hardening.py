import os
import subprocess
import sys
from pathlib import Path

from core.demo_vault import create_demo_vault_entries
from core.keepass_manager import KeePassManager


def test_demo_credentials_are_dynamic_and_isolated(tmp_path):
    first = create_demo_vault_entries()
    second = create_demo_vault_entries()

    first_passwords = [entry["password"] for entry in first]
    second_passwords = [entry["password"] for entry in second]
    assert first_passwords != second_passwords
    assert all("example.invalid" in entry["username"] or "demo" in entry["username"].casefold()
               for entry in first)
    assert all("Fictício" in entry["title"] or "Demonstração" in entry["title"]
               for entry in first)


def test_separate_processes_cannot_lock_the_same_vault(tmp_path):
    script = (
        "import sys,time\n"
        "from core.keepass_manager import KeePassManager\n"
        "from unittest.mock import patch\n"
        "p=sys.argv[1]\n"
        "with patch('core.keepass_manager.get_pasta_cofre', return_value=p):\n"
        " m=KeePassManager()\n"
        " if not m._acquire_vault_access_lock():\n"
        "  print('BLOCKED'); raise SystemExit(3)\n"
        " print('ACQUIRED', flush=True)\n"
        " time.sleep(2)\n"
        " m._release_vault_access_lock()\n"
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1])
    first = subprocess.Popen(
        [sys.executable, "-c", script, str(tmp_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=str(Path(__file__).resolve().parents[1]),
        env=env,
        text=True,
    )
    assert first.stdout.readline().strip() == "ACQUIRED"
    second = subprocess.run(
        [sys.executable, "-c", script, str(tmp_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=str(Path(__file__).resolve().parents[1]),
        env=env,
        text=True,
        timeout=5,
    )
    assert "BLOCKED" in second.stdout
    assert second.returncode == 3
    first.wait(timeout=5)
