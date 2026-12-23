"""Fan platform for integration_blueprint."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from homeassistant.components.fan import (
    FanEntity,
    FanEntityDescription,
    FanEntityFeature,
)
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ServiceValidationError
from homeassistant.helpers import config_validation as cv, entity_platform
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.restore_state import RestoreEntity
from homeassistant.helpers.update_coordinator import CoordinatorEntity, callback
from homeassistant.util.percentage import int_states_in_range
import voluptuous as vol

from .api import KdkDevice, KdkDeviceSettings
from .client import KdkHybridClient
from .combined import apply_settings, combined_settings
from .const import LOGGER, MAX_KELVIN, MIN_KELVIN
from .coordinator import KdkAiryDataUpdateCoordinator
from .data import KdkConfigEntry

WIND_SPEED_RANGE = (1, 10)  # Min and max speed, 1-10
Direction = Literal["forward", "reverse"]

SERVICE_SET_FAN_AND_LIGHT = "set_fan_and_light"
SET_FAN_AND_LIGHT_SCHEMA = {
    vol.Optional("fan_on"): cv.boolean,
    vol.Optional("light_on"): cv.boolean,
    vol.Optional("fan_percentage"): vol.All(vol.Coerce(int), vol.Range(0, 100)),
    vol.Optional("fan_direction"): vol.In(["forward", "reverse"]),
    vol.Optional("light_brightness_pct"): vol.All(vol.Coerce(int), vol.Range(0, 100)),
    vol.Optional("light_color_temp_kelvin"): vol.All(
        vol.Coerce(int), vol.Range(MIN_KELVIN, MAX_KELVIN)
    ),
}


async def async_setup_entry(
    hass: HomeAssistant,
    entry: KdkConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up the fan platform."""

    async_add_entities(
        IntegrationBlueprintFan(
            coordinator=entry.runtime_data.coordinator,
            entity_description=FanEntityDescription(
                key=f"{device.appliance_id}_fan",
                name=device.name,
                icon="mdi:ceiling-fan",
            ),
            appliance_id=device.appliance_id,
            api=entry.runtime_data.client,
            device=device,
        )
        for device in (await entry.runtime_data.client.get_registered_fans())
    )

    # Fan and light in one command: one round trip and one beep instead of two.
    entity_platform.async_get_current_platform().async_register_entity_service(
        SERVICE_SET_FAN_AND_LIGHT,
        cv.make_entity_service_schema(SET_FAN_AND_LIGHT_SCHEMA),
        "async_set_fan_and_light",
    )


class IntegrationBlueprintFan(CoordinatorEntity, FanEntity, RestoreEntity):
    """Representation of an Integration Blueprint Fan."""

    def __init__(
        self,
        coordinator: KdkAiryDataUpdateCoordinator,
        entity_description: FanEntityDescription,
        appliance_id: str,
        api: KdkHybridClient,
        device: KdkDevice,
    ) -> None:
        """Initialize the fan."""
        super().__init__(coordinator=coordinator)
        self.entity_description = entity_description
        self._attr_unique_id = f"{entity_description.key}_fan"
        self._attr_supported_features = (
            FanEntityFeature.TURN_ON
            | FanEntityFeature.TURN_OFF
            | FanEntityFeature.SET_SPEED
            | FanEntityFeature.DIRECTION
        )
        self._attr_speed_count = int_states_in_range(WIND_SPEED_RANGE)
        self._attr_is_on = False
        self._attr_percentage = 0
        self._attr_current_direction: Direction = "forward"
        self._appliance_id = appliance_id
        self._api = api
        self._device = device
        self._attr_unique_id = f"{appliance_id}_fan"
        self._last_known_speed: int = 100  # default fallback speed

    @property
    def available(self):
        """Return if entity is available."""
        return (
            self.coordinator.last_update_success
            and self._appliance_id in self.coordinator.data
        )

    async def async_added_to_hass(self) -> None:
        """Run when entity about to be added to hass."""
        await super().async_added_to_hass()
        if last_state := await self.async_get_last_state():
            if last_percentage := last_state.attributes.get("percentage"):
                if isinstance(last_percentage, int | float) and last_percentage > 0:
                    self._last_known_speed = int(last_percentage)
        self._handle_coordinator_update()

    @property
    def current_direction(self) -> Direction:
        """Return the current direction of the fan."""
        return self._attr_current_direction

    @property
    def speed_count(self) -> int:
        """Return the number of speeds the fan supports."""
        return self._attr_speed_count


    @callback
    def _handle_coordinator_update(self) -> None:
        """Handle updated data from the coordinator."""

        if self.coordinator.is_stale(self._appliance_id):
            LOGGER.debug("Coordinator data is stale, skipping")
            if not self.coordinator.last_update_success:
                self.async_write_ha_state()  # mark device as unavailable
            return

        device_settings: KdkDeviceSettings = self.coordinator.data.get(
            self._appliance_id
        )

        if not device_settings:
            self.async_write_ha_state()  # mark device as unavailable
            return

        self._attr_is_on = device_settings.fan_power
        self._attr_current_direction = device_settings.fan_direction
        if self._attr_is_on:
            self._attr_percentage = device_settings.fan_volume
            if device_settings.fan_volume:
                self._last_known_speed = device_settings.fan_volume
        else:
            self._attr_percentage = 0

        self.async_write_ha_state()

    async def async_set_fan_settings(self, settings: KdkDeviceSettings) -> None:
        """Set fan to the desired settings."""

        self._attr_is_on = settings.fan_power
        if self._attr_is_on:
            self._attr_percentage = settings.fan_volume
            if settings.fan_volume:
                self._last_known_speed = settings.fan_volume
        else:
            self._attr_percentage = 0
        self._attr_current_direction = settings.fan_direction

        self.async_write_ha_state()

        with self.coordinator.command(self._appliance_id):
            await self._api.change_settings(
                appliance_id=self._appliance_id,
                desired_setting=settings,
            )

    async def async_set_percentage(self, percentage: int) -> None:
        """Set the speed percentage of the fan."""

        await self.async_set_fan_settings(
            KdkDeviceSettings(
                fan_power=(percentage > 0),
                fan_volume=percentage,
                fan_direction=self._attr_current_direction
                or "forward",  # default to forward
            )
        )

    async def async_set_direction(self, direction: Direction) -> None:
        """Set the direction of the fan."""

        LOGGER.info(f"Set fan direction: {direction}")

        if self._attr_is_on is None:
            # If fan_power is unknown, only set ha_state
            self._attr_current_direction = direction
            self.async_write_ha_state()
        else:
            if self._attr_percentage is None:
                fan_volume = 100 if self._attr_is_on else 0
            else:
                fan_volume = self._attr_percentage

            await self.async_set_fan_settings(
                KdkDeviceSettings(
                    fan_power=self._attr_is_on,
                    fan_volume=fan_volume,
                    fan_direction=direction,
                )
            )

    async def async_turn_on(
        self,
        percentage: int | None = None,
        preset_mode: str | None = None,
        **kwargs: Any,
    ) -> None:
        """Turn on the fan."""

        await self.async_set_fan_settings(
            KdkDeviceSettings(
                fan_power=True,
                fan_volume=percentage or self._last_known_speed,
                fan_direction=self._attr_current_direction or "forward",
            )
        )

    async def async_turn_off(self, **kwargs: Any) -> None:
        """Turn the fan off."""

        await self.async_set_fan_settings(KdkDeviceSettings(fan_power=False))

    async def async_set_fan_and_light(self, **kwargs: Any) -> None:
        """Set the fan and its light in a single command."""

        current = self.coordinator.data.get(self._appliance_id)
        try:
            settings = combined_settings(
                current,
                # read now: an untested model's light is detected after setup
                self._api.has_lights(self._device),
                fallback_fan_volume=self._last_known_speed,
                **kwargs,
            )
        except ValueError as err:
            raise ServiceValidationError(str(err)) from err

        LOGGER.info(f"Set fan and light settings: {settings}")

        previous = (
            self._attr_is_on,
            self._attr_percentage,
            self._attr_current_direction,
            self._last_known_speed,
        )
        if settings.fan_power is not None:
            self._attr_is_on = settings.fan_power
            self._attr_percentage = settings.fan_volume if settings.fan_power else 0
            if settings.fan_volume:
                self._last_known_speed = settings.fan_volume
            if settings.fan_direction:
                self._attr_current_direction = settings.fan_direction
            self.async_write_ha_state()

        try:
            with self.coordinator.command(self._appliance_id):
                await self._api.change_settings(
                    appliance_id=self._appliance_id,
                    desired_setting=settings,
                )
        except Exception:
            # the fan didn't change: don't keep showing that it did
            (
                self._attr_is_on,
                self._attr_percentage,
                self._attr_current_direction,
                self._last_known_speed,
            ) = previous
            self.async_write_ha_state()
            raise

        # Show the change on the fan and the light at once, rather than at the
        # next poll, then confirm it with a fresh one.
        self.coordinator.async_set_updated_data(
            self.coordinator.data
            | {
                self._appliance_id: apply_settings(current, settings),
                "polled_time": datetime.now().timestamp(),
            }
        )
        await self.coordinator.async_request_refresh()
