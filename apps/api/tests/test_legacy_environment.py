import os

import repocheck_api


def test_legacy_settings_fill_only_missing_renamed_keys(monkeypatch):
    monkeypatch.setenv("VULNWEAVE_LEGACY_ONLY", "old")
    monkeypatch.setenv("VULNWEAVE_BOTH", "old")
    monkeypatch.setenv("REPOCHECK_BOTH", "new")
    monkeypatch.delenv("REPOCHECK_LEGACY_ONLY", raising=False)
    repocheck_api._adopt_legacy_environment()
    assert os.environ["REPOCHECK_LEGACY_ONLY"] == "old"
    assert os.environ["REPOCHECK_BOTH"] == "new"
    monkeypatch.delenv("REPOCHECK_LEGACY_ONLY")
