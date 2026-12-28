"""Runs the project's own tests."""

import subprocess
import sys


def main() -> int:
    return subprocess.run([sys.executable, "-m", "pytest"], check=False).returncode  # SA003


if __name__ == "__main__":
    sys.exit(main())
