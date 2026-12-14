"""Keep every test away from the developer's own settings.

A run reads a saved profile choice from the user's config folder and PQSCAN_PROFILE from the
environment. A test that picked either up would pass or fail depending on whose machine it
ran on.
"""
import pytest


@pytest.fixture(autouse=True)
def _no_personal_settings(monkeypatch, tmp_path_factory):
    monkeypatch.setenv("PQSCAN_CONFIG_DIR", str(tmp_path_factory.mktemp("pqscan-config")))
    monkeypatch.delenv("PQSCAN_PROFILE", raising=False)
