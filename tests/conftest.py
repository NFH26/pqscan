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


@pytest.fixture(autouse=True)
def _the_same_system_resolver_everywhere(monkeypatch):
    """Every test sees one system resolver, 192.0.2.53, whatever machine and OS it runs on.
    Windows keeps its resolvers in the registry and Linux in resolv.conf, and a test that read
    either passed on one and failed on the other. The readers are tested on their own, with
    files and registries made for the test; a test about having no resolver says so itself."""
    from pqc_scan import dns_client

    monkeypatch.setattr(dns_client, "_nameservers", lambda: ["192.0.2.53"])
