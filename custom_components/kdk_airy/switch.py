"""Switch platform for the native 1/f Yuragi breeze mode."""

from __future__ import annotations

from typing import Any

from homeassistant.components.switch import SwitchEntity
from homeassistant.core import HomeAssistant, callback
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .api import CommandInvalid, KdkDevice, KdkDeviceSettings
from .client import KdkHybridClient
from .coordinator import KdkAiryDataUpdateCoordinator
from .data import KdkConfigEntry

# These models document Yuragi, so register their switch even if the fan is
# offline during setup. Other models are added once they report the property.
YURAGI_MODELS = {"E48HP", "E48GP", "F40GP", "H56GP"}


async def async_setup_entry(
    hass: HomeAssistant,
    entry: KdkConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up a Yuragi switch for each compatible fan."""
    client = entry.runtime_data.client
    coordinator = entry.runtime_data.coordinator
    devices = await client.get_registered_fans()
    added: set[str] = set()

    @callback
    def _add_switches() -> None:
        switches = []
        for device in devices:
            if device.appliance_id in added:
                continue
            settings = coordinator.data.get(device.appliance_id)
            if device.product_code in YURAGI_MODELS or (
                settings is not None and settings.fan_yuragi is not None
            ):
                switches.append(KdkYuragiSwitch(coordinator, client, device))
                added.add(device.appliance_id)
        if switches:
            async_add_entities(switches)

    _add_switches()
    entry.async_on_unload(coordinator.async_add_listener(_add_switches))


class KdkYuragiSwitch(CoordinatorEntity, SwitchEntity):
    """Control the fan's native breeze mode, using only observed state."""

    _attr_icon = "mdi:weather-windy"

    def __init__(
        self,
        coordinator: KdkAiryDataUpdateCoordinator,
        client: KdkHybridClient,
        device: KdkDevice,
    ) -> None:
        """Initialize the mode switch."""
        super().__init__(coordinator)
        self._client = client
        self._device = device
        self._attr_unique_id = f"{device.appliance_id}_yuragi"
        self._attr_name = f"{device.name} 1/f Yuragi"

    @property
    def suggested_object_id(self) -> str:
        """Use the fan's name and a stable, short mode suffix."""
        return f"{self._device.name} Yuragi"

    @property
    def _settings(self) -> KdkDeviceSettings | None:
        return self.coordinator.data.get(self._device.appliance_id)

    @property
    def is_on(self) -> bool | None:
        """Return the reported Yuragi setting."""
        if settings := self._settings:
            return settings.fan_yuragi
        return None

    @property
    def available(self) -> bool:
        """Report unavailable when native local control is unavailable."""
        return (
            super().available
            and self.is_on is not None
            and self._client.has_local_status(self._device)
        )

    async def _async_set_yuragi(self, enabled: bool) -> None:
        try:
            await self._client.set_yuragi(self._device, enabled)
        except (CommandInvalid, OSError) as err:
            raise HomeAssistantError(str(err)) from err
        finally:
            await self.coordinator.async_request_refresh()

    async def async_turn_on(self, **kwargs: Any) -> None:
        """Enable Yuragi."""
        await self._async_set_yuragi(True)

    async def async_turn_off(self, **kwargs: Any) -> None:
        """Disable Yuragi."""
        await self._async_set_yuragi(False)
