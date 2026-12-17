"""Compare source version labels without running or packaging the application."""

import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


def extract(path, pattern):
    match = re.search(pattern, read(path), re.MULTILINE)
    if not match:
        raise ValueError(f"Missing version in {path}")
    return match.group(1)


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()


def main():
    lock = json.loads(read("desktop/frontend/package-lock.json"))
    versions = {
        "desktop": extract("desktop/app.go", r'^const appVersion = "([^"]+)"'),
        "wails": json.loads(read("desktop/wails.json"))["info"]["productVersion"],
        "frontend": json.loads(read("desktop/frontend/package.json"))["version"],
        "frontend_lock": lock["version"],
        "frontend_root": lock["packages"][""]["version"],
        "extension": json.loads(read("extension/manifest.json"))["version"],
        "notes": extract("RELEASE_NOTES.md", r"^Current version: [*]{2}([0-9.]+)[*]{2}"),
    }
    record = {
        "head": git("rev-parse", "HEAD"),
        "local_changes": bool(git("status", "--porcelain")),
        "source_versions": versions,
        "sha256": {
            path: hashlib.sha256((ROOT / path).read_bytes()).hexdigest()
            for path in ("go.sum", "desktop/go.sum", "desktop/frontend/package-lock.json")
        },
    }
    print(json.dumps(record, indent=2))
    if len(set(versions.values())) != 1:
        sys.exit("Source version labels disagree")


if __name__ == "__main__":
    main()
