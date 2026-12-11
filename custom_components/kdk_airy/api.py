"""KDK API Package."""

import asyncio
import base64
import contextlib
import hashlib
import html
import math
import re
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Literal, NamedTuple

import aiohttp

from .const import LOGGER


class KdkApiError(Exception):
    "Parent class for KDK command errors."


class CommandResultNotReady(KdkApiError):
    "Command results is still pending."


class CommandResultNotFound(KdkApiError):
    "Command results is not in the response."


class DeviceOffline(KdkApiError):
    "KDK device is turned off / unresponsive."


class CommandInvalid(KdkApiError):
    "Sent command is marked as invalid from server."


class AuthExpired(KdkApiError):
    "When the auth token has expired. It can happen either after 24 hours, or another device has logged in."


class InvalidAuth(KdkApiError):
    "Invalid username / password used."


class RefreshTokenExpired(KdkApiError):
    "When the refresh token has expired and full re-authentication is needed."


@dataclass
class TokenInfo:
    """Store token information with expiry tracking."""

    access_token: str
    refresh_token: str | None = None
    expires_at: datetime | None = None

    @property
    def is_expired(self) -> bool:
        """Check if the access token is expired or will expire soon (within 5 minutes)."""
        if not self.expires_at:
            return False
        return datetime.now(UTC) >= (self.expires_at - timedelta(minutes=5))

    @property
    def needs_refresh(self) -> bool:
        """Check if token needs refresh (expired but we have a refresh token)."""
        return self.is_expired and self.refresh_token is not None


# Models known to have a light (True) or not (False). Any other model is still
# added; whether it has a light is read from its first status reply.
KNOWN_MODELS: dict[str, bool] = {
    "E48HP": False,
    "E48GP": True,
    "H56GP": True,
    "48INCH-LED": True,
    "F40GP": True,
    "K12UC": True,
}


class KdkDevice(NamedTuple):
    "Represents a KDK device."

    appliance_id: str
    hashed_guid: str
    serial_number: str
    com_id: str
    product_code: str
    name: str
    has_lights: bool | None = None  # None: not known yet

    @classmethod
    def from_api(cls, data: dict) -> "KdkDevice":
        "Build a device from an entry of the cloud's device list."
        product_code = data.get("product_code") or ""
        return cls(
            appliance_id=data["appliance_id"],
            hashed_guid=data.get("hashed_guid") or "",
            serial_number=data.get("serial_number") or "",
            com_id=data.get("com_id") or "",
            product_code=product_code,
            name=data.get("name") or f"KDK {product_code or 'fan'}",
            has_lights=KNOWN_MODELS.get(product_code),
        )


@dataclass
class KdkDeviceSettings:
    "Represents the KDK Device settings."

    fan_power: bool | None = None
    fan_volume: int | None = (
        None  # Valid values are 10, 20, ... 90, 100 (increment of 10)
    )
    fan_direction: Literal["forward", "reverse"] | None = None
    fan_yuragi: bool | None = None

    has_light: bool | None = True
    light_power: bool | None = None
    light_mode: Literal["day", "night"] | None = None
    light_brightness: int | None = None  # Valid values are [0, 100] (increment of 1)
    light_colour: int | None = (
        None  # Valid values are [0 (warm), 100 (white)] (increment of 1)
    )
    light_night_light_brightness: Literal["low", "medium", "high"] | None = None

    beep: bool = True  # whether the fan beeps when it takes the command

    @staticmethod
    def parse_data_packet(packet: str):
        "Parse the packet and return the parsed KdkDeviceSettings."

        settings = KdkDeviceSettings()

        with contextlib.suppress(Exception):
            settings.fan_power = {"0": True, "1": False}[
                re.findall(r"(?<=0080013)\w{1}", packet)[0]
            ]

        with contextlib.suppress(Exception):
            settings.fan_volume = (
                int(re.findall(r"(?<=00F0013)\w{1}", packet)[0], 16) * 10
            )

        with contextlib.suppress(Exception):
            settings.fan_direction = {"1": "forward", "2": "reverse"}[
                re.findall(r"(?<=00F1014)\w{1}", packet)[0]
            ]

        if yuragi := re.search(r"00F201(30|31)", packet):
            settings.fan_yuragi = yuragi[1] == "30"

        with contextlib.suppress(Exception):
            settings.light_power = {"0": True, "1": False}[
                re.findall(r"(?<=00F3013)\w{1}", packet)[0]
            ]

        with contextlib.suppress(Exception):
            settings.light_mode = {"2": "day", "3": "night"}[
                re.findall(r"(?<=00F4014)\w{1}", packet)[0]
            ]

        with contextlib.suppress(Exception):
            settings.light_brightness = int(
                re.findall(r"(?<=00F501)\w{2}", packet)[0], 16
            )

        with contextlib.suppress(Exception):
            settings.light_colour = int(re.findall(r"(?<=00F601)\w{2}", packet)[0], 16)

        with contextlib.suppress(Exception):
            settings.light_night_light_brightness = {
                "64": "high",
                "32": "medium",
                "01": "low",
            }[re.findall(r"(?<=00F701)\w{2}", packet)[0]]

        return settings

    def create_command_packet(self):
        "Generate the packet with the desired (with defaults) settings."

        # self.set_defaults()

        remote_ctl_setting = "930142"
        ctl_opt_source = "FD0104"
        buzzer = "FC0130" if self.beep else "FC0131"
        melody = "FE0140"
        fan_power = {True: "800130", False: "800131"}.get(self.fan_power, None)
        if self.fan_power:
            speed = min(10, max(1, math.ceil(self.fan_volume / 10)))
            fan_volume = f"F0013{speed:X}"
            fan_direction = {"forward": "F10141", "reverse": "F10142"}[
                self.fan_direction
            ]
            fan_yuragi = "F20131"
        else:
            fan_volume = None
            fan_direction = None
            fan_yuragi = None

        light_power = {True: "F30130", False: "F30131"}.get(self.light_power, None)
        light_mode = {"day": "F40142", "night": "F40143"}.get(self.light_mode, None)
        light_brightness = (
            f"F501{format(self.light_brightness, 'X').rjust(2, '0')}"
            if self.light_brightness
            else None
        )
        light_colour = (
            f"F601{format(self.light_colour, 'X').rjust(2, '0')}"
            if self.light_colour is not None
            else None
        )
        light_night_light_brightness = {
            "low": "F70101",
            "medium": "F70132",
            "high": "F70164",
        }.get(self.light_night_light_brightness, None)
        fan_off_timer = "F804FF31FFFF"

        delimiter = "00"

        all_settings = [
            remote_ctl_setting,
            ctl_opt_source,
            buzzer,
            melody,
            fan_power,
            fan_volume,
            fan_direction,
            fan_yuragi,
            light_power,
            light_mode,
            light_brightness,
            light_colour,
            light_night_light_brightness,
            fan_off_timer,
        ]

        all_settings = [
            x for x in all_settings if x is not None
        ]  # Remove empty configs

        all_settings.insert(0, f"{len(all_settings):02X}")

        return delimiter.join(all_settings)


class KdkApiClient:
    "KDK API client."

    # Hard-coded values from the KDK Ceiling Fan app v1.1.0
    APP_KEY = "rZLwuRtU0nFb20Mh6LShL6uY3fZ5tBlarz4ONmdl"
    USER_AGENT = "CeilingFanKDK_prod_appStore/1.1.0 (iPhone; iOS 16.4.1; Scale/3.00)"
    CLIENT_ID = "cBobGHXGfRxMKXYXvMYevGPhMhFKpjsv"

    def __init__(
        self,
        username: str,
        password: str,
        session: aiohttp.ClientSession,
    ) -> None:
        "Initiate the KDK API client."

        self._username = username
        self._password = password
        self._session = session

        self._token_info: TokenInfo | None = None
        # appliance_ids whose last status read was refused rather than unanswered
        self.refused: set[str] = set()

        LOGGER.info("KDK API client initiated")

    @staticmethod
    async def _log_response_time(resp: aiohttp.ClientResponse, start_time: float):
        "Log the request duration."
        duration = asyncio.get_event_loop().time() - start_time
        LOGGER.debug(f"Request took {round(duration, 1)}s")

    async def login(self, force_new_login: bool = False):
        """Authenticate and get tokens."""
        if not force_new_login and self._token_info and not self._token_info.is_expired:
            LOGGER.debug("Using existing valid token")
            return

        if not force_new_login and self._token_info and self._token_info.needs_refresh:
            LOGGER.debug("Token expired, attempting refresh")
            try:
                await self._refresh_token()
                return
            except RefreshTokenExpired:
                LOGGER.warning("Refresh token expired, performing full login")
            except Exception as e:
                LOGGER.warning(f"Token refresh failed: {e}, performing full login")

        LOGGER.debug("Performing full login")
        await self._perform_full_login()

    async def _refresh_token(self):
        """Refresh the access token using the refresh token."""
        if not self._token_info or not self._token_info.refresh_token:
            raise RefreshTokenExpired("No refresh token available")

        try:
            response = await self._session.request(
                method="POST",
                url="https://authglb.digital.panasonic.com/oauth/token",
                json={
                    "grant_type": "refresh_token",
                    "refresh_token": self._token_info.refresh_token,
                    "client_id": self.CLIENT_ID,
                },
            )

            if response.status == 401:
                raise RefreshTokenExpired("Refresh token is invalid or expired")

            response.raise_for_status()
            token_data = await response.json()

            # Update token info
            self._token_info = TokenInfo(
                access_token=token_data["access_token"],
                refresh_token=token_data.get(
                    "refresh_token", self._token_info.refresh_token
                ),
                expires_at=datetime.now(UTC) + timedelta(seconds=3600),
                # N.B. refresh earlier as request somehow fails if set to 86400
                # + timedelta(seconds=token_data.get("expires_in", 86400)),
            )

            LOGGER.debug("Token refreshed successfully")

        except Exception as e:
            if isinstance(e, RefreshTokenExpired):
                raise
            LOGGER.error(f"Token refresh failed: {e}")
            raise RefreshTokenExpired(f"Failed to refresh token: {e}")

    async def _perform_full_login(self):
        """Perform the full OAuth login flow."""

        def __extract_form_values(html_string: str):
            # Extract wresult value using regex
            wresult_pattern = re.compile(r'name="wresult"\s+value="([^"]*)"')
            wresult_match = wresult_pattern.search(html_string)
            wresult_value = wresult_match.group(1) if wresult_match else None

            # Extract wctx value using regex
            wctx_pattern = re.compile(r'name="wctx"\s+value="([^"]*)"')
            wctx_match = wctx_pattern.search(html_string)
            wctx_value = wctx_match.group(1) if wctx_match else None

            # Unescape HTML entities in wctx (convert &#34; to " etc.)
            if wctx_value:
                wctx_value = html.unescape(wctx_value)

            return {
                "wresult": wresult_value,
                "wctx": wctx_value,  # Original unescaped string
            }

        code_verifier = secrets.token_urlsafe(64)
        state = secrets.token_urlsafe(64)
        digest = hashlib.sha256(code_verifier.encode()).digest()
        code_challenge = base64.urlsafe_b64encode(digest).decode().rstrip("=")

        request_1 = await self._session.request(
            method="GET",
            url=f"https://authglb.digital.panasonic.com/authorize?client_id={KdkApiClient.CLIENT_ID}&state={state}&code_challenge={code_challenge}&scope=openid%20offline_access%20mycfan.control&code_challenge_method=S256&prompt=login&response_type=code&redirect_uri=com.panasonic.jp.airinfinity://authglb.digital.panasonic.com/ios/com.panasonic.jp.airinfinity/callback&audience=https://digital.panasonic.com/{KdkApiClient.CLIENT_ID}/api/v1/&auth0Client=eyJuYW1lIjoiQXV0aDAuc3dpZnQiLCJlbnYiOnsic3dpZnQiOiI1LngiLCJpT1MiOiIxOC40In0sInZlcnNpb24iOiIyLjMuMiJ9",
            allow_redirects=False,
        )

        location = request_1.headers.get("location") or ""
        if "login?state=" not in location:
            raise KdkApiError(f"Unexpected authorize response ({request_1.status})")
        oauth_state = location.split("login?state=")[1].split("&")[0]

        request_2 = await self._session.request(
            method="POST",
            url="https://authglb.digital.panasonic.com/usernamepassword/login",
            json={
                "client_id": KdkApiClient.CLIENT_ID,
                "redirect_uri": "com.panasonic.jp.airinfinity://authglb.digital.panasonic.com/ios/com.panasonic.jp.airinfinity/callback?lang=en",
                "tenant": "pdpauthglb-a1",
                "response_type": "code",
                "scope": "openid offline_access mycfan.control",
                "audience": f"https://digital.panasonic.com/{KdkApiClient.CLIENT_ID}/api/v1/",
                "state": oauth_state,
                "_intstate": "deprecated",
                "username": self._username,
                "password": self._password,
                "lang": "en",
                "connection": "PanasonicID-Authentication",
            },
        )
        request_2_body = await request_2.text()
        if request_2.status >= 400:
            # Auth0 answers rejected credentials with 401/403, or a JSON error
            # naming the reason
            if request_2.status in (401, 403) or any(
                code in request_2_body
                for code in ("invalid_user_password", "access_denied")
            ):
                raise InvalidAuth("Username or password was rejected")
            raise KdkApiError(f"Login failed ({request_2.status})")
        request_2_form = __extract_form_values(request_2_body)
        if not request_2_form["wresult"] or not request_2_form["wctx"]:
            raise KdkApiError("Unexpected login response")

        request_3 = await self._session.request(
            method="POST",
            url="https://authglb.digital.panasonic.com/login/callback",
            data={
                "wa": "wsignin1.0",
                "wresult": request_2_form["wresult"],
                "wctx": request_2_form["wctx"],
            },
            allow_redirects=False,
        )

        request_4 = await self._session.request(
            method="GET",
            url=f"https://authglb.digital.panasonic.com{request_3.headers.get('location')}",
            allow_redirects=False,
        )

        location = request_4.headers.get("location") or ""
        if "code=" not in location:
            raise KdkApiError(f"Unexpected login callback ({request_4.status})")
        code = location.split("code=")[1].split("&")[0]

        request_5 = await self._session.request(
            method="POST",
            url="https://authglb.digital.panasonic.com/oauth/token",
            json={
                "grant_type": "authorization_code",
                "code": code,
                "code_verifier": code_verifier,
                "client_id": KdkApiClient.CLIENT_ID,
                "redirect_uri": "com.panasonic.jp.airinfinity://authglb.digital.panasonic.com/ios/com.panasonic.jp.airinfinity/callback",
            },
            allow_redirects=False,
        )

        token_data = await request_5.json(content_type=None)
        if not isinstance(token_data, dict) or "access_token" not in token_data:
            raise KdkApiError(f"Token exchange failed ({request_5.status})")

        # Store both access and refresh tokens
        self._token_info = TokenInfo(
            access_token=token_data["access_token"],
            refresh_token=token_data.get("refresh_token"),
            expires_at=datetime.now(UTC) + timedelta(seconds=3600),
            # N.B. refresh earlier as request somehow fails if set to 86400
            # + timedelta(seconds=token_data.get("expires_in", 86400)),
        )

        LOGGER.debug("Logged in successfully")

    def get_auth_headers(self):
        "Get the authentication headers."
        if not self._token_info:
            raise AuthExpired("No valid token available")

        return {
            "Authorization": self._token_info.access_token,
            "X-Timestamp": datetime.now(UTC).strftime("%Y%m%d%H%M%S"),
            "x-api-key": KdkApiClient.APP_KEY,
            "User-Agent": KdkApiClient.USER_AGENT,
        }

    async def _make_request(self, method: str, url: str, **kwargs):
        "Make an authenticated request with automatic token refresh."

        await self.login()

        extra_headers = kwargs.pop("headers", {})
        start_time = asyncio.get_event_loop().time()

        async with self._session.request(
            method, url, headers=self.get_auth_headers() | extra_headers, **kwargs
        ) as response:
            await self._log_response_time(response, start_time)

            if response.status == 401:
                # The token was revoked early (e.g. another login): log in
                # again and retry once. Login errors propagate as they are, so
                # a network blip isn't mistaken for bad credentials.
                LOGGER.warning("Received 401, logging in again")
                await self.login(force_new_login=True)

                async with self._session.request(
                    method,
                    url,
                    headers=self.get_auth_headers() | extra_headers,
                    **kwargs,
                ) as retry_response:
                    if retry_response.status == 401:
                        raise AuthExpired("Authentication failed after a new login")
                    retry_response.raise_for_status()
                    return await retry_response.json()

            response.raise_for_status()
            return await response.json()

    async def get_registered_fans(self) -> list[KdkDevice]:
        """Return every fan registered to the account, offline ones included."""
        data = await self._make_request(
            "GET", "https://prod.mycfan.pgtls.net/v1/mycfan/user/devices"
        )
        devices = []
        for entry in data.get("devices") or []:
            try:
                device = KdkDevice.from_api(entry)
            except (KeyError, TypeError, AttributeError) as err:
                LOGGER.warning(f"Skipping a device without an appliance ID: {err!r}")
                continue
            if device.product_code not in KNOWN_MODELS:
                LOGGER.warning(
                    f"{device.name} is a {device.product_code or 'unnamed'} model, "
                    "which hasn't been tested with this integration. Adding it "
                    "anyway; please report whether it works"
                )
            devices.append(device)
        return devices

    async def get_statuses(
        self, devices: list[KdkDevice]
    ) -> dict[str, KdkDeviceSettings]:
        "Get the current state of the devices and returns in the format { appliance_id: KdkDeviceSettings}."

        self.refused = set()
        if not devices:
            return {}

        sent_commands = {}
        send_error: Exception | None = None

        for device in devices:
            # A model not known to lack a light is asked for the light too
            get_status_packet = (
                "0F00800000F00000860000880000F80000F20000F10000F90000FA0000FB0000F30000F50000F40000F70000F600"
                if device.has_lights is not False
                else "0A00800000F00000860000880000F80000F20000F10000F90000FA0000FB00"
            )

            try:
                command_request_id = await self.send_command(
                    method="GET",
                    packet=get_status_packet,
                    appliance_id=device.appliance_id,
                )
            except (AuthExpired, InvalidAuth):
                raise
            except Exception as err:  # noqa: BLE001
                # one fan the cloud won't take a command for shouldn't fail the rest
                LOGGER.warning(f"Failed to request status for {device.name}: {err}")
                send_error = err
                continue
            sent_commands[device.appliance_id] = command_request_id

            LOGGER.debug(
                f"Command sent, waiting for command results {command_request_id}"
            )

        if not sent_commands and send_error is not None:
            raise send_error

        command_results = await self.get_command_results(
            command_request_ids=list(sent_commands.values())
        )

        statuses = {}

        for command_result_id, result in command_results.items():
            appliance_id = next(
                (key for key, val in sent_commands.items() if val == command_result_id),
                None,
            )

            if not appliance_id:
                continue

            if isinstance(result, CommandInvalid):
                self.refused.add(appliance_id)
            if isinstance(result, Exception) or not result.get("packet"):
                appliance_name = next(
                    x.name for x in devices if x.appliance_id == appliance_id
                )
                LOGGER.warning(
                    f"Failed to get status for {appliance_name}: {result.__class__.__name__}"
                )
                continue

            statuses[appliance_id] = KdkDeviceSettings.parse_data_packet(
                packet=result["packet"]
            )

        return statuses

    async def change_settings(
        self, appliance_id: str, desired_setting: KdkDeviceSettings
    ):
        "Update the state of the device."

        packet = desired_setting.create_command_packet()
        LOGGER.debug(f"Sent packet = {packet}")

        command_request_id = await self.send_command(
            method="SET", appliance_id=appliance_id, packet=packet
        )
        LOGGER.debug(f"Requested change request ID: {command_request_id}")

        command_result = await self.get_command_result(
            command_request_id=command_request_id
        )
        LOGGER.debug(f"Result = {command_result}")

    async def send_command(
        self, method: Literal["SET", "GET"], appliance_id: str, packet: str
    ):
        "Send the command to device."

        data = await self._make_request(
            "POST",
            "https://prod.mycfan.pgtls.net/v1/mycfan/deviceControls",
            json={
                "appliance_id": appliance_id,
                "method": method,
                "packet": packet,
            },
        )

        return data["accepted_id"]

    async def get_command_result(self, command_request_id: str):
        "Get the result for the sent command."

        for _ in range(6):  # Prevent excessive API calls
            data = await self._make_request(
                "GET",
                "https://prod.mycfan.pgtls.net/v1/mycfan/deviceControls",
            )

            command_results: list[dict] = data["controls"]

            response: dict = next(
                filter(
                    lambda x: x.get("accepted_id", None) == command_request_id,
                    command_results,
                ),
                None,
            )

            if not response:
                raise CommandResultNotFound

            status = response.get("status")
            result = response.get("result")

            if status == "inprogress":
                LOGGER.warning(response)
                await asyncio.sleep(1)  # Wait before retrying
                continue

            if status == "complete":
                if result == "no_response":
                    raise DeviceOffline(response)
                if result == "error_response":
                    raise CommandInvalid(response)
                if result == "success_response":
                    return response

            raise CommandInvalid(response)

        raise CommandResultNotReady(response)

    async def get_command_results(self, command_request_ids: list[str]):
        "Get the results for the sent commands in the format  { command_request_id: Result | Exception }."

        command_results = {}

        for command_request_id in command_request_ids:
            command_results.setdefault(command_request_id, CommandResultNotFound())

        for _ in range(6):  # Prevent excessive API calls
            try:
                await asyncio.sleep(1)  # Throttle
                data = await self._make_request(
                    "GET",
                    "https://prod.mycfan.pgtls.net/v1/mycfan/deviceControls",
                )

                for command_result in data["controls"]:
                    command_result_id = command_result.get("accepted_id")
                    status = command_result.get("status")
                    result = command_result.get("result")

                    if command_result_id not in command_request_ids:
                        continue

                    if status == "inprogress":
                        command_results[command_result_id] = CommandResultNotReady()
                        continue

                    if status == "complete":
                        if result == "no_response":
                            command_results[command_result_id] = DeviceOffline(
                                command_result
                            )
                            continue
                        if result == "error_response":
                            command_results[command_result_id] = CommandInvalid(
                                command_result
                            )
                            continue
                        if result == "success_response":
                            command_results[command_result_id] = command_result
                            continue

                    command_results[command_result_id] = CommandInvalid(command_result)
            except Exception as error:  # noqa: BLE001
                LOGGER.error(error)

            should_poll_again = False

            for result in command_results.values():
                if isinstance(result, (CommandResultNotReady, CommandResultNotFound)):
                    should_poll_again = True
                    break

            if not should_poll_again:
                break

        return command_results
