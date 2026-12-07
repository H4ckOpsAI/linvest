"""Private copies of hand-authored inputs. No acquisition or production writer."""

import json
import os
import shutil
from pathlib import Path

import pytest

from linvest import verify_bundle

FIXTURES = Path(__file__).parent / "fixtures"


class Case:
    def __init__(self, parent):
        self.root = parent / "bundle-demo"
        shutil.copytree(FIXTURES / "bundle-demo", self.root)
        self.manifest_path = self.root / "manifest.json"
        self.manifest = json.loads(self.manifest_path.read_bytes())
        self.analysis = json.loads((FIXTURES / "analysis.json").read_bytes())

    def save(self):
        self.manifest_path.write_text(json.dumps(self.manifest), encoding="utf-8")

    def verify(self, **kwargs):
        fd = os.open(self.root.parent, os.O_DIRECTORY)
        try:
            return verify_bundle(fd, self.root.name, **kwargs)
        finally:
            os.close(fd)

    def blob(self, i=0):
        return self.root / self.manifest["artifacts"][i]["path"]


@pytest.fixture
def case(tmp_path):
    return Case(tmp_path)


@pytest.fixture
def snapshot(case):
    result = case.verify()
    assert result.snapshot is not None, result
    return result.snapshot
