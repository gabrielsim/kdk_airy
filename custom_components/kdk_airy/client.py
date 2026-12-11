"""Local-first KDK client with cloud fallback.

Exposes the same calls as KdkApiClient, so the coordinator and entities don't
care which path a device takes. Routing mirrors the official app: the cloud
supplies the device list, a LAN broadcast maps each device's hashed_guid to an
IP, and any device not reachable on the LAN goes through the cloud.
"""

from __future__ import annotations

import asyncio
import time

from .api import (
    CommandInvalid,
    InvalidAuth,
    KdkApiClient,
    KdkDevice,
    KdkDeviceSettings,
)
from .const import LOGGER
from .local import (
    ESV_GET,
    ESV_GET_RES,
    ESV_GET_SNA,
    ESV_SET_RES,
    ESV_SETC,
    LocalTransport,
    async_discover,
    props_to_cloud_packet,
    settings_to_props,
    status_props,
)

# Fans are on DHCP, so addresses are rediscovered rather than remembered.
REDISCOVER_UNMAPPED = 60  # a registered fan hasn't been found on the LAN yet
REDISCOVER_AFTER_FAILURE = 10  # a local request just went unanswered
REDISCOVER_PERIODIC = 600
MAX_MISSES = 3  # consecutive unanswered polls before a fan is treated as moved
STATUS_TIMEOUT = 3.0  # how long one fan's status read may take, busy spells included
COMMAND_TIMEOUT = 3.0  # how long one fan's command may take, busy spells included
BUSY_RETRY = 0.3  # wait between requests while a fan is still busy with a command


class KdkHybridClient:
    "KDK client that talks to fans on the LAN when it can and the cloud when it can't."

    def __init__(self, cloud: KdkApiClient, beep: bool = True) -> None:
        "Wrap a cloud client."
        self._cloud = cloud
        self._beep = beep
        self._local: LocalTransport | None = None
        self._broadcast: list[str] = []
        self._devices: list[KdkDevice] | None = None
        self._ips: dict[str, str] = {}  # hashed_guid -> ip
        self._misses: dict[str, int] = {}
        self._last_discovery = 0.0
        self._discovery_task: asyncio.Task | None = None
        self._all_local = False
        self._local_status_ids: set[str] = set()
        self._cloud_auth_failed = False
        self._command_locks: dict[str, asyncio.Lock] = {}
        self._command_seq: dict[tuple[str, bool, bool], int] = {}
        self._lights: dict[str, bool] = {}  # appliance_id -> light seen, for new models

    @property
    def all_local(self) -> bool:
        "Whether the last poll reached every fan on the LAN."
        return self._all_local

    def has_lights(self, device: KdkDevice) -> bool | None:
        "Whether a fan has a light: known for tested models, else read from its replies."
        if device.has_lights is not None:
            return device.has_lights
        return self._lights.get(device.appliance_id)

    def has_local_status(self, device: KdkDevice) -> bool:
        """Whether the most recent poll reached this fan over the LAN."""
        return self._local is not None and device.appliance_id in self._local_status_ids

    @property
    def cloud_auth_failed(self) -> bool:
        "Whether the last poll's cloud fallback had its credentials rejected."
        return self._cloud_auth_failed

    async def async_start(self, broadcast_addrs: list[str]) -> None:
        "Bind the local socket and find the fans. Falls back to cloud-only on failure."
        self._broadcast = list(broadcast_addrs)
        try:
            self._local = await LocalTransport.create()
        except OSError as err:
            LOGGER.warning(
                "Local control disabled, using the cloud only: could not bind UDP "
                f"3610 ({err}). Another process on this host (e.g. an ECHONET Lite "
                "integration) is probably holding it"
            )
            return
        if not self._broadcast:
            LOGGER.warning(
                "Local control disabled, using the cloud only: no IPv4 network "
                "adapter is enabled in Home Assistant's network settings"
            )
            return
        # Known devices let the first search report how many fans it found. A
        # failure here is left to the coordinator's own fetch, which turns it
        # into a setup retry or reauth.
        try:
            await self.get_registered_fans()
        except Exception as err:  # noqa: BLE001
            LOGGER.debug(f"Device list not fetched before discovery: {err}")
        await self._async_discover()

    async def async_stop(self) -> None:
        "Release UDP 3610 so a reload can bind it again."
        if self._discovery_task is not None:
            self._discovery_task.cancel()
            self._discovery_task = None
        if self._local is not None:
            self._local.close()
            self._local = None

    async def login(self, force_new_login: bool = False):
        "Log in to the cloud, which still supplies the device list and the fallback."
        return await self._cloud.login(force_new_login=force_new_login)

    async def get_registered_fans(self) -> list[KdkDevice]:
        "Return the account's fans, fetched from the cloud once."
        if self._devices is None:
            self._devices = await self._cloud.get_registered_fans()
        return self._devices

    # ---------------------------------------------------------------- discovery

    async def _async_discover(self) -> None:
        if self._local is None or not self._broadcast:
            return
        self._last_discovery = time.monotonic()
        try:
            found = await async_discover(
                self._broadcast,
                expect={d.hashed_guid for d in self._devices or []},
            )
        except OSError as err:
            LOGGER.debug(f"Local discovery failed: {err}")
            return

        for guid, ip in found.items():
            # After a DHCP swap another fan may still be mapped to this address;
            # it would get this fan's replies and commands.
            for other in [g for g, i in self._ips.items() if i == ip and g != guid]:
                del self._ips[other]
                self._misses.pop(other, None)
            if self._ips.get(guid) != ip:
                LOGGER.debug(f"Fan {guid[:12]} found at {ip}")
                self._ips[guid] = ip
                # Only a new address clears the misses: a fan that answers the
                # search but not status reads must still reach MAX_MISSES.
                self._misses.pop(guid, None)

        if self._devices is not None:
            local = sum(1 for d in self._devices if d.hashed_guid in self._ips)
            LOGGER.debug(
                f"{local} of {len(self._devices)} fans reachable locally "
                f"(searched {', '.join(self._broadcast)})"
            )

    def _schedule_discovery(self, min_age: float) -> None:
        "Rediscover in the background, unless one ran recently or is running."
        if self._local is None:
            return
        if self._discovery_task is not None and not self._discovery_task.done():
            return
        if time.monotonic() - self._last_discovery < min_age:
            return
        self._discovery_task = asyncio.create_task(self._async_discover())

    def _record_miss(self, device: KdkDevice) -> None:
        guid = device.hashed_guid
        self._misses[guid] = self._misses.get(guid, 0) + 1
        if self._misses[guid] >= MAX_MISSES and guid in self._ips:
            LOGGER.debug(
                f"{device.name} unanswered {MAX_MISSES} times locally, using the cloud"
            )
            del self._ips[guid]
            self._misses.pop(guid, None)
        self._schedule_discovery(REDISCOVER_AFTER_FAILURE)

    # ------------------------------------------------------------------ polling

    async def get_statuses(
        self, devices: list[KdkDevice]
    ) -> dict[str, KdkDeviceSettings]:
        "Get every device's state, locally where possible, as {appliance_id: settings}."
        devices = [d._replace(has_lights=self.has_lights(d)) for d in devices]
        statuses = await self._async_get_statuses(devices)
        self._detect_lights(devices, statuses)
        return statuses

    def _detect_lights(
        self, devices: list[KdkDevice], statuses: dict[str, KdkDeviceSettings]
    ) -> None:
        """Settle whether an untested model has a light, from its first reply.

        A fan without one answers the light properties empty (locally) or has
        the cloud refuse the read; either way it's asked for its fan only from
        then on.
        """
        for device in devices:
            if device.has_lights is not None:
                continue
            if (settings := statuses.get(device.appliance_id)) is not None:
                found = settings.light_power is not None
            elif device.appliance_id in self._cloud.refused:
                found = False
            else:
                continue  # unanswered: ask again next poll
            self._lights[device.appliance_id] = found
            LOGGER.info(
                f"{device.name} ({device.product_code}) "
                f"{'has' if found else 'has no'} light"
            )

    async def _async_get_statuses(
        self, devices: list[KdkDevice]
    ) -> dict[str, KdkDeviceSettings]:
        self._cloud_auth_failed = False
        if self._local is None:
            self._local_status_ids.clear()
            return await self._cloud.get_statuses(devices) if devices else {}

        if any(d.hashed_guid not in self._ips for d in devices):
            self._schedule_discovery(REDISCOVER_UNMAPPED)
        else:
            self._schedule_discovery(REDISCOVER_PERIODIC)

        local = [d for d in devices if d.hashed_guid in self._ips]
        results = await asyncio.gather(
            *(self._async_local_status(d) for d in local), return_exceptions=True
        )

        statuses: dict[str, KdkDeviceSettings] = {}
        cloud = [d for d in devices if d.hashed_guid not in self._ips]
        for device, result in zip(local, results):
            if isinstance(result, BaseException):
                # One dropped packet shouldn't make a fan unavailable: ask the
                # cloud this time, and only stop trying locally after repeats.
                LOGGER.debug(f"No local status from {device.name}: {result!r}")
                self._record_miss(device)
                cloud.append(device)
                continue
            self._misses.pop(device.hashed_guid, None)
            statuses[device.appliance_id] = KdkDeviceSettings.parse_data_packet(
                packet=props_to_cloud_packet(result)
            )

        self._local_status_ids = set(statuses)
        self._all_local = bool(devices) and not cloud
        if not cloud:
            return statuses
        try:
            return statuses | await self._cloud.get_statuses(cloud)
        except Exception as err:  # noqa: BLE001
            if not statuses:
                # nothing answered locally: fail exactly as before local support
                raise
            # A changed password shouldn't take the local fans down with the
            # cloud ones; the coordinator asks for reauth and keeps polling.
            self._cloud_auth_failed = isinstance(err, InvalidAuth)
            # The local fans are fine; don't fail the whole update for the rest.
            LOGGER.warning(f"Cloud fallback failed for {len(cloud)} fan(s): {err}")
            return statuses

    async def _async_local_status(self, device: KdkDevice) -> list:
        """Read one fan's status properties, waiting out a busy spell.

        For about a second after it accepts a command, a fan answers status
        reads with Get_SNA and every property empty (measured on an E48GP).
        That means "busy", not "unknown": publishing it would blank the fan's
        and light's state in HA, and make "turn on at last setting" fall back to
        defaults. So read again until real values come back. A Get_SNA that does
        carry data is a genuine partial reply and is used as is.
        """
        loop = asyncio.get_running_loop()
        deadline = loop.time() + STATUS_TIMEOUT
        ip = self._ips[device.hashed_guid]
        wanted = status_props(device.has_lights is not False)
        while True:
            esv, props = await self._local.request(
                ip, ESV_GET, wanted, timeout=max(0.1, deadline - loop.time())
            )
            if esv == ESV_GET_RES or (
                esv == ESV_GET_SNA and any(edt for _, edt in props)
            ):
                return props
            if loop.time() + BUSY_RETRY >= deadline:
                raise TimeoutError(
                    f"{device.name} still busy after {STATUS_TIMEOUT:.0f}s "
                    f"(ESV {esv:02X}, no property values)"
                )
            await asyncio.sleep(BUSY_RETRY)

    # ----------------------------------------------------------------- commands

    async def set_yuragi(self, device: KdkDevice, enabled: bool) -> None:
        """Change the native breeze mode on a running fan and verify its state."""
        device = device._replace(has_lights=self.has_lights(device))
        async with self._command_locks.setdefault(device.appliance_id, asyncio.Lock()):
            ip = self._ips.get(device.hashed_guid)
            if self._local is None or ip is None:
                raise CommandInvalid("Yuragi requires a local connection to the fan")

            status = KdkDeviceSettings.parse_data_packet(
                props_to_cloud_packet(await self._async_local_status(device))
            )
            if status.fan_yuragi is None:
                raise CommandInvalid("The fan did not report its Yuragi state")
            if status.fan_yuragi is enabled:
                return
            if status.fan_power is not True:
                raise CommandInvalid("Turn on the fan before changing Yuragi")
            if self._ips.get(device.hashed_guid) != ip:
                raise CommandInvalid("The fan's local address changed; try Yuragi again")

            desired_setting = KdkDeviceSettings(
                fan_power=True, fan_yuragi=enabled, beep=self._beep
            )
            await self._async_apply_local_settings(device, ip, desired_setting)
            if self._ips.get(device.hashed_guid) != ip:
                raise CommandInvalid("The fan's local address changed during the command")
            updated = KdkDeviceSettings.parse_data_packet(
                props_to_cloud_packet(await self._async_local_status(device))
            )
            if updated.fan_yuragi is not enabled:
                raise CommandInvalid("The fan did not confirm the requested Yuragi state")

    async def change_settings(
        self, appliance_id: str, desired_setting: KdkDeviceSettings
    ) -> None:
        "Apply settings, locally if the fan is reachable, else through the cloud."
        desired_setting.beep = self._beep
        # Settings are absolute, so a command still waiting when a newer one for
        # the same part (fan or light) arrives is dropped: dragging a slider
        # sends where it stopped, not every step on the way.
        key = (
            appliance_id,
            desired_setting.fan_power is not None,
            desired_setting.light_power is not None,
        )
        seq = self._command_seq[key] = self._command_seq.get(key, 0) + 1
        # One command per fan at a time: a fan refuses commands while it's busy
        # with the last one, and a retried older command mustn't land last.
        async with self._command_locks.setdefault(appliance_id, asyncio.Lock()):
            if self._command_seq[key] != seq:
                LOGGER.debug(f"Dropped a command superseded by a newer one: {key}")
                return
            await self._async_change_settings(appliance_id, desired_setting)

    async def _async_change_settings(
        self, appliance_id: str, desired_setting: KdkDeviceSettings
    ) -> None:
        device = next(
            (d for d in self._devices or [] if d.appliance_id == appliance_id), None
        )
        ip = self._ips.get(device.hashed_guid) if device else None

        if self._local is not None and ip is not None:
            try:
                await self._async_apply_local_settings(device, ip, desired_setting)
            except OSError as err:  # includes TimeoutError and ConnectionError
                LOGGER.warning(
                    f"{device.name} didn't answer locally ({err}), using the cloud"
                )
                self._record_miss(device)
            else:
                return

        await self._cloud.change_settings(
            appliance_id=appliance_id, desired_setting=desired_setting
        )

    async def _async_apply_local_settings(
        self, device: KdkDevice, ip: str, desired_setting: KdkDeviceSettings
    ) -> None:
        """Apply an acknowledged LAN command or raise if the fan rejected it."""
        props = settings_to_props(desired_setting)
        esv, reply = await self._async_local_set(device, ip, props)
        if esv == ESV_SET_RES:
            LOGGER.debug(f"{device.name} set locally: {desired_setting}")
            return
        # SetC_SNA isn't all-or-nothing: the accepted properties have already
        # applied. Retrying via the cloud would be refused too.
        refused = [f"{epc:02X}" for epc, edt in reply if edt]
        if len(refused) == len(props):
            raise CommandInvalid(
                f"{device.name} stayed busy for {COMMAND_TIMEOUT:.0f}s and "
                f"refused the command (ESV {esv:02X})"
            )
        raise CommandInvalid(
            f"{device.name} refused {', '.join(refused) or 'the command'} "
            f"(ESV {esv:02X})"
        )

    async def _async_local_set(
        self, device: KdkDevice, ip: str, props: list
    ) -> tuple[int, list]:
        """Send a SetC, waiting out a busy spell.

        Just after accepting a command, a fan refuses the next one outright:
        SetC_SNA with every property echoed back as refused, the command
        counterpart of the empty Get_SNA in _async_local_status. Seen when
        changing speed in quick succession. So send again until it's accepted;
        a refusal of only some properties is a genuine one and is returned.
        """
        loop = asyncio.get_running_loop()
        deadline = loop.time() + COMMAND_TIMEOUT
        while True:
            esv, reply = await self._local.request(
                ip, ESV_SETC, props, timeout=max(0.1, deadline - loop.time())
            )
            refused = sum(1 for _, edt in reply if edt)
            busy = esv != ESV_SET_RES and refused == len(props)
            if not busy or loop.time() + BUSY_RETRY >= deadline:
                return esv, reply
            LOGGER.debug(f"{device.name} busy, sending the command again")
            await asyncio.sleep(BUSY_RETRY)
