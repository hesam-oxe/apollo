import asyncio

from apollo.core.consent import Capability, ConsentManager


def test_passive_always_granted():
    cm = ConsentManager(interactive=False)
    assert asyncio.run(cm.require(Capability.PASSIVE, "anything")) is True


def test_non_interactive_denies_active():
    cm = ConsentManager(interactive=False)
    assert asyncio.run(cm.require(Capability.ACTIVE_TESTS, "xss probes")) is False


def test_flag_grant():
    cm = ConsentManager(granted={Capability.ACTIVE_TESTS}, interactive=False)
    assert asyncio.run(cm.require(Capability.ACTIVE_TESTS, "sqli probes")) is True


def test_no_destructive_capability_exists():
    values = {c.value for c in Capability}
    for forbidden in ("destructive", "anti_forensics", "persistence"):
        assert forbidden not in values
