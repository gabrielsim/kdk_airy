"""A poll that overlaps a command must not undo what the command did."""

import asyncio
from datetime import datetime
from unittest.mock import AsyncMock, patch

import pytest

from custom_components.kdk_airy.api import (
    CommandInvalid,
    KdkApiClient,
    KdkDevice,
    KdkDeviceSettings,
)
from custom_components.kdk_airy.client import KdkHybridClient

FAN = KdkDevice("a1", "g1", "", "", "E48GP", "Bed", True)

ON = KdkDeviceSettings(
    fan_power=True,
    fan_volume=40,
    fan_direction="forward",
    light_power=True,
    light_mode="day",
    light_brightness=60,
    light_colour=50,
)

COMMANDS = [
    ("fan", "fan.bed"),
    ("light", "light.bed"),
]


@pytest.mark.parametrize(("domain", "entity_id"), COMMANDS)
async def test_poll_overlapping_a_command_is_ignored(hass, setup, domain, entity_id):
    entry = await setup([FAN], {"a1": ON})
    coordinator = entry.runtime_data.coordinator
    overlapping = {}

    def state():
        return hass.states.get(entity_id).state

    async def change_settings(**kwargs):
        # A poll starts now, before the fan has applied the command
        overlapping.update({"a1": ON, "polled_time": datetime.now().timestamp()})
        coordinator.async_set_updated_data(dict(overlapping))
        assert state() == "off"

    with patch.object(KdkHybridClient, "change_settings", side_effect=change_settings):
        await hass.services.async_call(
            domain, "turn_off", {"entity_id": entity_id}, blocking=True
        )
    assert state() == "off"

    # The same poll finishing after the command is just as old
    coordinator.async_set_updated_data(dict(overlapping))
    assert state() == "off"

    # A poll started afterwards counts, e.g. turned back on with the remote
    coordinator.async_set_updated_data(
        {"a1": ON, "polled_time": datetime.now().timestamp()}
    )
    assert state() == "on"


async def test_polls_resume_after_a_failed_command(hass, setup):
    entry = await setup([FAN], {"a1": ON})
    with (
        patch.object(
            KdkHybridClient, "change_settings", AsyncMock(side_effect=CommandInvalid("busy"))
        ),
        pytest.raises(CommandInvalid),
    ):
        await hass.services.async_call(
            "fan", "turn_off", {"entity_id": "fan.bed"}, blocking=True
        )
    entry.runtime_data.coordinator.async_set_updated_data(
        {"a1": ON, "polled_time": datetime.now().timestamp()}
    )
    assert hass.states.get("fan.bed").state == "on"


async def test_real_poll_spanning_a_command_is_ignored(hass, setup):
    coordinator = (await setup([FAN], {"a1": ON})).runtime_data.coordinator
    poll_started = asyncio.Event()
    command_finished = asyncio.Event()
    poll = None

    async def get_statuses(*args, **kwargs):
        poll_started.set()
        await command_finished.wait()
        return {"a1": ON}  # read before the fan applied the command

    async def change_settings(**kwargs):
        nonlocal poll
        poll = asyncio.create_task(coordinator.async_refresh())
        await poll_started.wait()

    with (
        patch.object(KdkApiClient, "get_statuses", side_effect=get_statuses),
        patch.object(KdkHybridClient, "change_settings", side_effect=change_settings),
    ):
        await hass.services.async_call(
            "fan", "turn_off", {"entity_id": "fan.bed"}, blocking=True
        )
        command_finished.set()
        await poll
    assert hass.states.get("fan.bed").state == "off"


async def test_outage_after_a_command_shows_unavailable(hass, setup):
    coordinator = (await setup([FAN], {"a1": ON})).runtime_data.coordinator
    with patch.object(KdkHybridClient, "change_settings", AsyncMock()):
        await hass.services.async_call(
            "fan", "turn_off", {"entity_id": "fan.bed"}, blocking=True
        )
    with patch.object(
        KdkApiClient, "get_statuses", AsyncMock(side_effect=OSError("down"))
    ):
        await coordinator.async_refresh()
    assert hass.states.get("fan.bed").state == "unavailable"
    assert hass.states.get("light.bed").state == "unavailable"

    # and comes back with the next good poll
    await coordinator.async_refresh()
    assert hass.states.get("fan.bed").state == "on"
    assert hass.states.get("light.bed").state == "on"
