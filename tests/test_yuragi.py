"""Exercise native Yuragi state, local control, and normal fan commands."""

import asyncio
import unittest
from unittest.mock import AsyncMock, Mock

from custom_components.kdk_airy.api import (
    CommandInvalid,
    KdkApiClient,
    KdkDevice,
    KdkDeviceSettings,
)
from custom_components.kdk_airy.client import KdkHybridClient
from custom_components.kdk_airy.local import (
    ESV_GET,
    ESV_GET_RES,
    ESV_SET_RES,
    ESV_SETC,
    LocalTransport,
    props_to_cloud_packet,
    settings_to_props,
)
from custom_components.kdk_airy.switch import async_setup_entry

FAN = KdkDevice("fan", "hashed-guid", "", "", "E48HP", "Living Room", False)
FAN_IP = "192.0.2.1"


def _status(*, power=True, yuragi=False):
    return ESV_GET_RES, [
        (0x80, b"\x30" if power else b"\x31"),
        (0xF0, b"\x34"),
        (0xF1, b"\x41"),
        (0xF2, b"\x30" if yuragi else b"\x31"),
    ]


class YuragiCodecTests(unittest.TestCase):
    def test_status_decoder_recognizes_both_values_and_ignores_unknown_values(self):
        for data, expected in (
            (b"\x30", True),
            (b"\x31", False),
            (b"\x33", None),
            (b"", None),
        ):
            with self.subTest(data=data):
                settings = KdkDeviceSettings.parse_data_packet(
                    props_to_cloud_packet([(0xF2, data)])
                )
                self.assertIs(settings.fan_yuragi, expected)

    def test_normal_lan_speed_command_does_not_write_yuragi(self):
        settings = KdkDeviceSettings(
            fan_power=True, fan_volume=40, fan_direction="forward"
        )
        self.assertNotIn(0xF2, dict(settings_to_props(settings)))
        self.assertIn("00F20131", settings.create_command_packet())

    def test_local_yuragi_writes_require_running_power(self):
        for enabled, value in ((True, b"\x30"), (False, b"\x31")):
            with self.subTest(enabled=enabled):
                running = KdkDeviceSettings(fan_power=True, fan_yuragi=enabled)
                props = dict(settings_to_props(running))
                self.assertEqual(props[0x80], b"\x30")
                self.assertEqual(props[0xF2], value)
                stopped = KdkDeviceSettings(fan_power=False, fan_yuragi=enabled)
                self.assertNotIn(0xF2, dict(settings_to_props(stopped)))


class YuragiCommandTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.cloud = Mock(spec=KdkApiClient)
        self.local = Mock(spec=LocalTransport)
        self.client = KdkHybridClient(self.cloud, beep=False)
        self.client._devices = [FAN]
        self.client._local = self.local
        self.client._ips[FAN.hashed_guid] = FAN_IP

    async def test_lan_command_checks_current_power_and_confirms_state_after_write(self):
        self.local.request.side_effect = [
            _status(),
            (ESV_SET_RES, []),
            _status(yuragi=True),
        ]
        await self.client.set_yuragi(FAN, True)

        requests = self.local.request.await_args_list
        self.assertEqual([req.args[1] for req in requests], [ESV_GET, ESV_SETC, ESV_GET])
        self.assertEqual(
            dict(requests[1].args[2]),
            {0xFD: b"\x03", 0xFC: b"\x31", 0xFE: b"\x40", 0x80: b"\x30", 0xF2: b"\x30"},
        )
        self.cloud.change_settings.assert_not_awaited()

    async def test_local_yuragi_read_uses_discovered_light_capability(self):
        unknown = FAN._replace(product_code="unknown", has_lights=None)
        self.client._lights[unknown.appliance_id] = False
        self.local.request.return_value = _status(yuragi=True)

        await self.client.set_yuragi(unknown, True)

        self.local.request.assert_awaited_once()
        self.assertNotIn(0xF3, dict(self.local.request.await_args.args[2]))

    async def test_offline_or_stopped_fan_does_not_receive_a_write(self):
        self.client._ips.clear()
        with self.assertRaisesRegex(CommandInvalid, "requires a local connection"):
            await self.client.set_yuragi(FAN, True)
        self.local.request.assert_not_awaited()
        self.client._ips[FAN.hashed_guid] = FAN_IP

        self.local.request.return_value = _status(power=False)
        with self.assertRaisesRegex(CommandInvalid, "Turn on the fan"):
            await self.client.set_yuragi(FAN, True)
        self.local.request.assert_awaited_once()
        self.assertEqual(self.local.request.await_args.args[1], ESV_GET)
        self.cloud.change_settings.assert_not_awaited()

    async def test_accepted_command_with_unchanged_readback_is_reported_as_failure(self):
        self.local.request.side_effect = [
            _status(),
            (ESV_SET_RES, []),
            _status(),
        ]
        with self.assertRaisesRegex(CommandInvalid, "did not confirm"):
            await self.client.set_yuragi(FAN, True)
        self.cloud.change_settings.assert_not_awaited()

    async def test_lan_failure_does_not_fall_back_to_cloud(self):
        self.local.request.side_effect = [_status(), TimeoutError]
        with self.assertRaises(TimeoutError):
            await self.client.set_yuragi(FAN, True)
        self.cloud.change_settings.assert_not_awaited()

    async def test_rediscovery_during_status_poll_cannot_send_to_the_previous_ip(self):
        async def status_after_address_changed(*args, **kwargs):
            self.client._ips[FAN.hashed_guid] = "192.0.2.2"
            return _status()

        self.local.request.side_effect = status_after_address_changed
        with self.assertRaisesRegex(CommandInvalid, "address changed"):
            await self.client.set_yuragi(FAN, True)
        self.local.request.assert_awaited_once()
        self.cloud.change_settings.assert_not_awaited()

    async def test_speed_and_yuragi_share_a_lock_without_coalescing_together(self):
        read_started = asyncio.Event()
        finish_read = asyncio.Event()
        seen = []

        async def receive(ip, esv, props, **kwargs):
            seen.append((esv, dict(props)))
            if len(seen) == 1:
                read_started.set()
                await finish_read.wait()
                return _status()
            if esv == ESV_GET:
                return _status(yuragi=True)
            return ESV_SET_RES, []

        self.local.request.side_effect = receive
        toggle = asyncio.create_task(self.client.set_yuragi(FAN, True))
        await read_started.wait()
        speed = asyncio.create_task(
            self.client.change_settings(
                FAN.appliance_id,
                KdkDeviceSettings(fan_power=True, fan_volume=60, fan_direction="forward"),
            )
        )
        await asyncio.sleep(0)
        self.assertEqual(len(seen), 1)
        finish_read.set()
        await asyncio.gather(toggle, speed)
        self.assertEqual([esv for esv, _ in seen], [ESV_GET, ESV_SETC, ESV_GET, ESV_SETC])
        self.assertEqual(seen[1][1][0xF2], b"\x30")
        self.assertNotIn(0xF2, seen[3][1])
        self.assertEqual(seen[3][1][0xF0], b"\x36")


class YuragiPlatformTests(unittest.IsolatedAsyncioTestCase):
    async def test_known_fan_exists_offline_and_switch_uses_real_local_status(self):
        other = FAN._replace(appliance_id="other", product_code="unknown")
        client = Mock()
        client.get_registered_fans = AsyncMock(return_value=[FAN, other])
        coordinator = Mock(last_update_success=True, data={})
        entry = Mock()
        entry.runtime_data.client = client
        entry.runtime_data.coordinator = coordinator
        add_entities = Mock()

        await async_setup_entry(Mock(), entry, add_entities)
        switch, = add_entities.call_args.args[0]
        self.assertEqual(switch.unique_id, FAN.appliance_id + "_yuragi")
        self.assertEqual(switch.suggested_object_id, "Living Room Yuragi")
        self.assertFalse(switch.available)

        coordinator.data[FAN.appliance_id] = KdkDeviceSettings(fan_yuragi=False)
        client.has_local_status.return_value = True
        self.assertIs(switch.is_on, False)
        self.assertTrue(switch.available)

        client.has_local_status.return_value = False
        self.assertFalse(switch.available)

        coordinator.data[other.appliance_id] = KdkDeviceSettings(fan_yuragi=True)
        coordinator.async_add_listener.call_args.args[0]()
        new_switch, = add_entities.call_args.args[0]
        self.assertEqual(new_switch.unique_id, other.appliance_id + "_yuragi")
        self.assertIs(new_switch.is_on, True)
