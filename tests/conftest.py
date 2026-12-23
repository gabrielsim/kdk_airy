"""Fixtures for KDK Airy tests."""

from unittest.mock import AsyncMock, patch

from homeassistant.const import CONF_PASSWORD, CONF_USERNAME
import pytest
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.kdk_airy.api import KdkApiClient
from custom_components.kdk_airy.client import KdkHybridClient
from custom_components.kdk_airy.const import DOMAIN


@pytest.fixture(autouse=True)
def auto_enable_custom_integrations(enable_custom_integrations):
    """Load the integration from custom_components in every test."""
    yield


@pytest.fixture
async def setup(hass):
    """Set up the integration with the given fans, cloud-only and mocked."""
    patches = []

    async def _setup(devices, status):
        entry = MockConfigEntry(
            domain=DOMAIN, unique_id="x", data={CONF_USERNAME: "a", CONF_PASSWORD: "p"}
        )
        entry.add_to_hass(hass)
        patches.extend(
            [
                patch.object(KdkApiClient, "get_registered_fans", AsyncMock(return_value=devices)),
                patch.object(KdkApiClient, "get_statuses", AsyncMock(return_value=status)),
                patch.object(KdkHybridClient, "async_start", AsyncMock()),
                patch(
                    "custom_components.kdk_airy.network.async_get_adapters",
                    AsyncMock(return_value=[]),
                ),
            ]
        )
        for p in patches:
            p.start()
        assert await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()
        return entry

    yield _setup
    for p in patches:
        p.stop()
