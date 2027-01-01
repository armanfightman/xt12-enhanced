"""Read the Core version once. Keep artifacts of different checkpoints apart."""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
VERSION, LABEL = re.search(
    r'^const version = "([0-9]+\.[0-9]+\.[0-9]+-(lab\.[0-9]+))"$',
    (ROOT / "control.go").read_text(encoding="utf-8"), re.M).groups()
OUTPUT = ROOT / "out" / LABEL

if __name__ == "__main__":
    print(LABEL)
