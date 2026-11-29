"""Entry point: python run.py <command>   (see README.md)"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from inboxsentinel.cli import main  # noqa: E402

if __name__ == "__main__":
    main()
