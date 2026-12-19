# pylint: disable=too-many-lines
import asyncio
import datetime
import hashlib
import json
import logging
import socket
import time
import uuid
from base64 import b64decode, b64encode, urlsafe_b64decode
from contextlib import aclosing, asynccontextmanager
from functools import partial
from typing import Any, AsyncIterator, Callable
from xml.etree import ElementTree

from aiohttp import ClientResponseError, ClientSession, ClientTimeout
from cryptography.hazmat.primitives import padding, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from hikconnect import stream
from hikconnect.exceptions import (
    CallError,
    CaptchaRequired,
    DeviceOffline,
    IsapiError,
    LoginError,
    PushError,
    SnapshotError,
    StreamError,
    UnlockError,
)
from hikconnect.push import Push
from hikconnect.redact import mask_serial, mask_serials, redact, redact_error
from hikconnect.stream import Frame
from hikconnect.talk import Talk, open_talk

log = logging.getLogger(__name__)

# HcPushManager.buildLoginParam and j1n.d() of the app: the LongLink is registered by the login
# and by each session refresh
# the least time between two session refreshes which repeat a failed push registration
PUSH_REFRESH_INTERVAL = 600
PUSH_REGISTRATION = {
    "pushRegisterJson": '[{"channel":99}]',
    "pushExtJson": '{"language":"default"}',
}


class _HikConnectClient(ClientSession):
    # 32 lowercase hex digits like the hardware code of the app (MD5Util.f)
    FEATURE_CODE = "4f41243847da693a4f356c0486114bc6"
    # BuildConfig.PUSH_TYPE of the app, also the push app type
    APP_ID = "HikConnect2022"
    # cuName of the login and refresh, the app sends the base64 phone model (opm.h)
    TERMINAL_NAME = b64encode(b"Home Assistant").decode()

    def __init__(self):
        # the headers of the app 7.0.220.1028 (rng.a), the user ID is added after login
        headers = {
            "clientType": "55",
            "clientVersion": "7.0.220.1028",
            "osVersion": "14",
            "netType": "WIFI",
            "clientNo": "",
            "appChannel": "googlePlay",
            "customno": "1000002",
            "lang": "en-US",
            "featureCode": self.FEATURE_CODE,
            "appId": self.APP_ID,
        }
        super().__init__(raise_for_status=True, headers=headers)

    def set_session_id(self, session_id):
        self.headers.update({"sessionId": session_id})


class HikConnect:
    # pylint: disable=too-many-public-methods,too-many-instance-attributes

    BASE_URL = "https://api.hik-connect.com"
    # handled by login(), login v2 would fail with them as well
    LOGIN_ERRORS = (1011, 1013, 1014, 1015, 1100, 1101, 1226, 6002)

    CALL_STATUS_MAPPING = {
        1: "idle",
        2: "ringing",
        3: "call in progress",
        # the "status" of the caller info (ISAPI or "verFlag" 1)
        "idle": "idle",
        "ring": "ringing",
        "onCall": "call in progress",
    }
    CALL_INFO_MAPPING = {
        "buildingNo": "building_number",
        "floorNo": "floor_number",
        "zoneNo": "zone_number",
        "unitNo": "unit_number",
        "devNo": "device_number",
        "devType": "device_type",
        "lockNum": "lock_number",
    }

    ISAPI_TIMEOUT = ClientTimeout(total=15)
    # reasons reported by indoor stations, see DeviceSettingServiceImpl of the app
    ISAPI_ERROR_MESSAGES = {
        "noSetAlarmPassword": "set the arm/disarm password on the indoor station first",
        "1073770505": "set the arm/disarm password on the indoor station first",
        "1073784445": "enable the alarm function on the indoor station first",
        "noRequest": "no call in progress",
    }

    def __init__(self):
        self._refresh_session_id = None
        self._username = None
        self._user_id = None
        self.login_valid_until = None
        self._push_registered = False
        self._push_refreshed_at = -float(PUSH_REFRESH_INTERVAL)
        self._encrypt_pwds: dict[str, str] = {}
        self._code_mismatch_warned: set[str] = set()
        self.client = _HikConnectClient()
        # no default headers, for requests that must go without the session of `client`:
        # removing it from `client` would strip it from every request sent meanwhile (issue #93)
        self._call_status_client = ClientSession(raise_for_status=True)

    async def login(
        self, username: str, password: str, redirect: str = "", image_code: str = ""
    ):
        """
        Login to HikConnect and save state for use by other methods.

        Like the app, the login is repeated with `redirect="1"` at the regional API domain
        after code 1100. After `CaptchaRequired`, repeat it with the code from `get_captcha()`.
        """
        res_json = await self._post_login(
            username,
            hashlib.md5(password.encode("utf-8")).hexdigest(),
            redirect,
            image_code,
        )
        code = res_json["meta"]["code"]

        # LoginActivity.q4 of the app opens the CAPTCHA screen on 1015, which then shows
        # 1015 as a wrong username or password (k0n)
        if code in (1013, 1014, 1226) or (code == 1015 and image_code):
            raise LoginError(
                "Login failed, probably wrong username/password combination."
            )

        if code == 1015:
            raise CaptchaRequired("Login needs a CAPTCHA code.")

        if code in (1011, 1101):
            raise CaptchaRequired("Wrong CAPTCHA code.")

        if res_json["meta"]["code"] == 6002:
            # YSNETSDK_WEB_HARDWARE_SIGNATURE_ERROR, the app asks for a code to bind the terminal
            raise LoginError(
                "Login of a new terminal needs a verification code, please turn off the terminal "
                "binding in the Hik-Connect app and then retry."
            )

        if res_json["meta"]["code"] == 1100:
            # https://github.com/tomasbedrich/home-assistant-hikconnect/issues/16
            new_api_domain = res_json["loginArea"]["apiDomain"]
            self.BASE_URL = f"https://{new_api_domain}"
            log.debug("Switching API domain to '%s' (code 1100)", self.BASE_URL)
            return await self.login(username, password, "1", image_code)

        if "loginSession" not in res_json:
            raise LoginError(
                f"Login failed with code {res_json['meta']['code']}: {res_json['meta'].get('message')}"
            )

        try:
            session_id = res_json["loginSession"]["sessionId"]
        except KeyError as e:  # pragma: no cover
            raise LoginError("Unable to parse session_id from response.") from e
        try:
            refresh_session_id = res_json["loginSession"]["rfSessionId"]
        except KeyError as e:  # pragma: no cover
            raise LoginError("Unable to parse refresh_session_id from response.") from e

        # The server may return a regional API domain even with a code-200 response.
        # Always switch to it so that all subsequent calls go to the correct endpoint.
        # Without this, data calls to the global endpoint return 401 for regional accounts.
        login_area = res_json.get("loginArea") or {}
        regional_domain = login_area.get("apiDomain")
        if (
            self.BASE_URL == type(self).BASE_URL
            and regional_domain
            and f"https://{regional_domain}" != self.BASE_URL
        ):
            log.debug(
                "Switching API domain from '%s' to regional '%s' (loginArea in code-200 response)",
                self.BASE_URL,
                regional_domain,
            )
            self.BASE_URL = f"https://{regional_domain}"

        self._handle_login_response(session_id, refresh_session_id)
        # the app sends it as the handler of call operations, the login can be an e-mail
        self._username = (res_json.get("loginUser") or {}).get("username") or username
        self._user_id = (res_json.get("loginUser") or {}).get("userId")
        if self._user_id:
            self.client.headers["userId"] = self._user_id

        log.info("Login successful")

    async def _post_login(
        self, username: str, password_md5: str, redirect: str, image_code: str
    ) -> dict:
        """Login v6 like the app, or login v2 if it fails for an unknown reason."""
        try:
            res_json = await self._login_v6(
                username, password_md5, redirect, image_code
            )
        except (ClientResponseError, KeyError, ValueError) as e:
            log.warning(
                "Login v6 failed with %s: %s, trying login v2",
                type(e).__name__,
                redact_error(e),
            )
        else:
            log.debug("Got login v6 response '%s'", redact(res_json))
            code = res_json["meta"]["code"]
            if "loginSession" in res_json or code in self.LOGIN_ERRORS:
                self._push_registered = True
                return res_json
            log.warning("Login v6 failed with code %s, trying login v2", code)

        # unlike v6, login v2 does not register the push
        self._push_registered = False
        data = {
            "account": username,
            "password": password_md5,
        }
        if image_code:
            data["imageCode"] = image_code
        async with self.client.post(
            f"{self.BASE_URL}/v3/users/login/v2", data=data
        ) as res:
            res_json = await res.json()
        log.debug("Got login response '%s'", redact(res_json))
        return res_json

    async def _login_v6(
        self, username: str, password_md5: str, redirect: str, image_code: str
    ) -> dict:
        """Login like the app, the password is encrypted by the public key of the server (j1n)."""
        async with self.client.get(f"{self.BASE_URL}/v3/users/publickey") as res:
            res_json = await res.json()
        public_key = serialization.load_der_public_key(b64decode(res_json["publicKey"]))
        if not isinstance(public_key, rsa.RSAPublicKey):
            raise ValueError("The login public key is not an RSA key")
        password = public_key.encrypt(
            f"{password_md5},{int(time.time())}".encode(), PKCS1v15()
        )
        data = {
            "account": username,
            "password": b64encode(password).decode(),
            "featureCode": _HikConnectClient.FEATURE_CODE,
            "cuName": _HikConnectClient.TERMINAL_NAME,
            "longitude": "",
            "latitude": "",
            "smsToken": "",
            "redirect": redirect,
            **PUSH_REGISTRATION,
            "msgType": "0",
            "supportSelectRegion": "false",
            "checkSign": "true",
        }
        if image_code:
            data["imageCode"] = image_code
        async with self.client.post(
            f"{self.BASE_URL}/v3/users/login/v6", data=data
        ) as res:
            return await res.json()

    async def get_captcha(self, username: str) -> bytes:
        """Return the CAPTCHA image to solve after `CaptchaRequired` (aqx of the app)."""
        async with self.client.get(
            f"{self.BASE_URL}/v3/captcha",
            params={"account": username, "featureCode": _HikConnectClient.FEATURE_CODE},
        ) as res:
            image = await res.read()
            if not image or image.startswith(b"{"):
                raise LoginError(f"No CAPTCHA image, got '{image[:200]!r}'")
            return image

    async def refresh_login(self):
        """Refresh session_id for currently logged in user."""
        data = {
            "refreshSessionId": self._refresh_session_id,
            "featureCode": _HikConnectClient.FEATURE_CODE,
            "checkRedirect": "true",
            "cuName": _HikConnectClient.TERMINAL_NAME,
            **PUSH_REGISTRATION,
        }
        async with self._call_status_client.put(
            f"{self.BASE_URL}/v3/apigateway/login",
            data=data,
            headers=self._headers_without_session(),
        ) as res:
            res_json = await res.json()
        log.debug("Got refresh login response '%s'", redact(res_json))

        try:
            session_id = res_json["sessionInfo"]["sessionId"]
        except KeyError as e:  # pragma: no cover
            raise LoginError("Unable to parse session_id from response.") from e
        try:
            refresh_session_id = res_json["sessionInfo"]["refreshSessionId"]
        except KeyError as e:  # pragma: no cover
            raise LoginError("Unable to parse refresh_session_id from response.") from e

        self._handle_login_response(session_id, refresh_session_id)
        self._push_registered = True

        log.info("Login refreshed successfuly")

    def _headers_without_session(self) -> dict[str, str]:
        """The headers of `client` without the session, for `_call_status_client`."""
        return {k: v for k, v in self.client.headers.items() if k != "sessionId"}

    def _handle_login_response(self, session_id, refresh_session_id):
        self.client.set_session_id(session_id)
        self.login_valid_until = self._decode_jwt_expiration(session_id)
        log.debug("Session valid until %s", self.login_valid_until)
        self._refresh_session_id = refresh_session_id

    def is_refresh_login_needed(self):
        if not self.login_valid_until:
            return True
        return (self.login_valid_until - datetime.datetime.now()) < datetime.timedelta(
            hours=1
        )

    async def get_devices(self):
        """Get info about devices associated with currently logged user."""
        limit, offset, has_next_page = 50, 0, True
        while has_next_page:
            async with self.client.get(
                f"{self.BASE_URL}/v3/userdevices/v1/devices/pagelist?groupId=-1&limit={limit}&offset={offset}&filter=TIME_PLAN,CONNECTION,SWITCH,STATUS,STATUS_EXT,WIFI,NODISTURB,P2P,KMS,HIDDNS"
            ) as res:
                res_json = await res.json()
            log.debug("Got device list response '%s'", redact(res_json))
            log.info("Received device list")
            for device in res_json["deviceInfos"]:
                parsed = self._parse_device(device, res_json)
                status = (res_json.get("statusInfos") or {}).get(parsed["serial"]) or {}
                if parsed["is_encrypted"] and status.get("encryptPwd"):
                    self._encrypt_pwds[parsed["serial"]] = status["encryptPwd"]
                yield parsed
            offset += limit
            has_next_page = res_json["page"]["hasNext"]

    @classmethod
    def _parse_device(cls, device, res_json):
        serial = device["deviceSerial"]
        conn = (res_json.get("connectionInfos") or {}).get(serial) or {}
        status = (res_json.get("statusInfos") or {}).get(serial) or {}
        wifi = (res_json.get("wifiInfos") or {}).get(serial) or {}

        is_online = cls._parse_is_online(device)
        local_ip = cls._clean_ip(conn.get("localIp")) or cls._clean_ip(
            wifi.get("address")
        )
        wan_ip = cls._clean_ip(conn.get("netIp"))
        wifi_signal = (
            wifi.get("signal") if isinstance(wifi.get("signal"), int) else None
        )

        # Cloud keeps stale IP/signal after device goes offline; clear them.
        if not is_online:
            local_ip = wan_ip = wifi_signal = None

        return {
            "id": device["fullSerial"],
            "name": device["name"],
            "serial": serial,
            "type": device["deviceType"],
            "version": device["version"],
            "locks": cls._parse_locks(status),
            "local_ip": local_ip,
            "wan_ip": wan_ip,
            "is_online": is_online,
            "wifi_signal": wifi_signal,
            "update_available": cls._parse_update_available(status),
            "is_encrypted": cls._parse_is_encrypted(status),
            "talk": cls._parse_support(device, "2"),
            "relays": cls._parse_support(device, "501"),
            "isapi": cls._parse_support(device, "145") == 1,
            "is_intercom": device.get("deviceSubCategory") == "VIS",
        }

    @staticmethod
    def _clean_ip(value):
        if not isinstance(value, str) or not value or value == "0.0.0.0":
            return None
        return value

    @staticmethod
    def _parse_is_online(device):
        # statusInfos.globalStatus is the defence (arming) state, not connectivity
        code = device.get("status")
        return (code == 1) if code is not None else None

    @staticmethod
    def _parse_update_available(status):
        value = status.get("upgradeAvailable")
        return bool(value) if value is not None else None

    @staticmethod
    def _parse_is_encrypted(status):
        # "Image and Video Encryption" with the device verification code
        value = status.get("isEncrypt")
        return bool(value) if value is not None else None

    @staticmethod
    def _parse_support(device, capability):
        # "2" = support_talk: 0 = none, 1 = full duplex, 3 = push to talk
        # (StreamConst.TALK_FULL_DUPLEX / TALK_HALF_DUPLEX of the app)
        # "501" = support_relaycontrol_num: number of relays
        # "145" = support_isapi: 1 if the app talks ISAPI for call status and unlock
        try:
            return int(json.loads(device["supportExt"]).get(capability, 0))
        except (KeyError, TypeError, ValueError):
            return 0

    @staticmethod
    def _parse_locks(status):
        # "lockNum" format: {"1":1,"2":1,...} meaning <channel number>: <number of locks connected>
        # Some devices don't have "lockNum" (e.g. NVRs like DS-7608NI-K2-8P).
        try:
            locks_json = json.loads(status["optionals"]["lockNum"])
        except KeyError:
            return {}
        return {int(k): v for k, v in locks_json.items()}

    async def get_cameras(self, device_serial: str):
        """Get info about cameras connected to a device."""
        async with self.client.get(
            f"{self.BASE_URL}/v3/userdevices/v1/cameras/info?deviceSerial={device_serial}"
        ) as res:
            res_json = await res.json()
        log.debug("Got camera list response '%s'", redact(res_json))
        log.info("Received camera info for device '%s'", mask_serial(device_serial))
        for camera in res_json["cameraInfos"]:
            yield {
                "id": camera["cameraId"],
                "name": camera["cameraName"],
                "channel_number": camera["channelNo"],
                "signal_status": camera["deviceChannelInfo"]["signalStatus"],
                "is_shown": camera["isShow"],
            }

    # ------------------------------------------------------------------
    # Area (group) management
    # ------------------------------------------------------------------

    async def get_areas(self, device_serial: str):
        """Get all areas (groups) configured on a device.

        Yields dicts with keys:
            group_id (int), device_serial (str), group_name (str),
            group_type (int), mode (int), create_time (int), modify_time (int)

        ``mode`` meanings (as observed): 0 = disarmed, 1 = armed, 2 = armed-silent.
        """
        async with self.client.get(
            f"{self.BASE_URL}/v3/devices/group/{device_serial}/list"
        ) as res:
            res_json = await res.json()
        log.debug("Got area list response '%s'", redact(res_json))
        log.info("Received area list for device '%s'", mask_serial(device_serial))
        for area in res_json["list"]:
            yield {
                "group_id": area["groupId"],
                "device_serial": area["groupDevSerial"],
                "group_name": area["groupName"],
                "group_type": area["groupType"],
                "mode": area["mode"],
                "create_time": area["createTime"],
                "modify_time": area["modifyTime"],
            }

    async def get_area(self, device_serial: str, group_id: int):
        """Get the member resources belonging to an area.

        Returns a list of dicts with keys:
            group_id (int), device_serial (str), member_id (str)

        ``member_id`` corresponds to a camera ``id`` returned by ``get_cameras()``.
        """
        async with self.client.get(
            f"{self.BASE_URL}/v3/devices/group/{device_serial}/{group_id}"
        ) as res:
            res_json = await res.json()
        log.debug("Got area detail response '%s'", redact(res_json))
        log.info(
            "Received area detail for device '%s' group '%d'",
            mask_serial(device_serial),
            group_id,
        )
        return [
            {
                "group_id": member["groupId"],
                "device_serial": member["groupDevSerial"],
                "member_id": member["memberId"],
            }
            for member in res_json["list"]
        ]

    async def create_area(
        self, device_serial: str, group_name: str, resource_ids: list
    ):
        """Create a new area (group) on a device.

        Args:
            device_serial: Serial of the NVR/device.
            group_name: Human-readable name for the new area.
            resource_ids: List of camera ``id`` strings to include in the area.
                          Camera IDs can be obtained from ``get_cameras()``.
                          Must contain at least one ID.

        Returns:
            dict with the same shape as items yielded by ``get_areas()``:
            ``group_id``, ``device_serial``, ``group_name``, ``group_type``,
            ``mode``, ``create_time``, ``modify_time``.
        """
        payload = {"groupName": group_name, "resourceIds": resource_ids}
        async with self.client.post(
            f"{self.BASE_URL}/v3/devices/group/{device_serial}", json=payload
        ) as res:
            res_json = await res.json()
        log.debug("Got create area response '%s'", redact(res_json))
        log.info(
            "Created area '%s' on device '%s'", group_name, mask_serial(device_serial)
        )
        if "groupInfo" not in res_json:
            raise ValueError(f"API error creating area: {redact(res_json)}")
        info = res_json["groupInfo"]
        return {
            "group_id": info["groupId"],
            "device_serial": info["groupDevSerial"],
            "group_name": info["groupName"],
            "group_type": info["groupType"],
            "mode": info["mode"],
            "create_time": info["createTime"],
            "modify_time": info["modifyTime"],
        }

    async def update_area(
        self, device_serial: str, group_id: int, group_name: str, resource_ids: list
    ):
        """Update an existing area (group) on a device.

        .. note::
            The Hik-Connect API does not support a PATCH/PUT verb for groups.
            This method implements update as **delete → recreate**: the old area
            is deleted and a new one is created with the same name and the
            supplied member list.  The returned dict contains the new
            ``group_id`` assigned by the API — callers must update any stored
            references.

        Args:
            device_serial: Serial of the NVR/device.
            group_id: ID of the area to replace (from ``get_areas()``).
            group_name: Name for the recreated area.
            resource_ids: Complete list of camera ``id`` strings for the area.
                          Must contain at least one ID.

        Returns:
            dict with the same shape as ``create_area()`` / ``get_areas()``
            items, including the new ``group_id``.
        """
        await self.delete_area(device_serial, group_id)
        result = await self.create_area(device_serial, group_name, resource_ids)
        log.info(
            "Area '%d' on device '%s' replaced by new area '%d'",
            group_id,
            mask_serial(device_serial),
            result["group_id"],
        )
        return result

    # pylint: disable=too-many-arguments
    async def edit_area_members(
        self,
        device_serial: str,
        group_id: int,
        *,
        add_ids: list | None = None,
        remove_ids: list | None = None,
        group_name: str | None = None,
    ) -> dict:
        """Add and/or remove members from an area, auto-deleting if it becomes empty.

        Fetches the current member list, applies additions and removals, then
        either updates the area (members remain) or deletes it (no members left).
        The area cannot be empty on the Hik-Connect platform, so deletion is
        automatic when the last member would be removed.

        Args:
            device_serial: Serial of the NVR/device.
            group_id: ID of the area to edit (from ``get_areas()``).
            add_ids: Camera IDs to add to the area.  Duplicates are ignored.
            remove_ids: Camera IDs to remove from the area.  Unknown IDs are
                        ignored.
            group_name: Name to preserve on the area when updating.  If ``None``
                        the name is fetched automatically via ``get_areas()``.
                        Pass it explicitly to avoid an extra API round-trip when
                        the caller already has the area info cached.

        Returns:
            dict with key ``"action"``:

            * ``"updated"`` — area was modified; also contains ``"member_ids"``
              (the new list of member IDs after the edit).
            * ``"deleted"`` — area was deleted because no members remained.

        Raises:
            ValueError: If both ``add_ids`` and ``remove_ids`` are empty or
                        ``None``.
            LookupError: If ``group_name`` is ``None`` and the area cannot be
                         found in ``get_areas()`` (e.g. wrong ``group_id``).
        """
        add_ids = list(add_ids or [])
        remove_ids_set = set(remove_ids or [])

        if not add_ids and not remove_ids_set:
            raise ValueError(
                "At least one of 'add_ids' or 'remove_ids' must be provided."
            )

        # Fetch current members
        current_members = await self.get_area(device_serial, group_id)
        current_ids = [m["member_id"] for m in current_members]

        # Resolve group_name if not supplied
        if group_name is None:
            async for area in self.get_areas(device_serial):
                if area["group_id"] == group_id:
                    group_name = area["group_name"]
                    break
            if group_name is None:
                raise LookupError(
                    f"Area with group_id={group_id} not found on device '{mask_serial(device_serial)}'."
                )

        # Build new member list: (current ∪ add_ids) \ remove_ids, preserving order
        seen: set[str] = set()
        new_ids: list[str] = []
        for mid in current_ids + add_ids:
            if mid not in remove_ids_set and mid not in seen:
                seen.add(mid)
                new_ids.append(mid)

        if not new_ids:
            # Last member removed — the API forbids empty areas, so delete it
            await self.delete_area(device_serial, group_id)
            log.info(
                "Area '%d' on device '%s' deleted (no members remaining)",
                group_id,
                mask_serial(device_serial),
            )
            return {"action": "deleted", "group_id": group_id}

        # update_area = delete + recreate; returns new group info
        new_area = await self.update_area(device_serial, group_id, group_name, new_ids)
        log.info(
            "Area '%d' on device '%s' updated -> new group_id=%d, %d member(s)",
            group_id,
            mask_serial(device_serial),
            new_area["group_id"],
            len(new_ids),
        )
        return {
            "action": "updated",
            "group_id": new_area["group_id"],
            "member_ids": new_ids,
        }

    async def delete_area(self, device_serial: str, group_id: int):
        """Delete an area (group).

        Args:
            device_serial: Serial of the NVR/device.
            group_id: ID of the area to delete (from ``get_areas()``).
        """
        async with self.client.delete(
            f"{self.BASE_URL}/v3/devices/group/{device_serial}/{group_id}"
        ) as res:
            res_json = await res.json()
        log.debug("Got delete area response '%s'", redact(res_json))

        meta = res_json.get("meta", {})
        if meta.get("code") != 200:
            raise ValueError(f"API error deleting area: {redact(res_json)}")

        log.info(
            "Deleted area '%d' on device '%s'", group_id, mask_serial(device_serial)
        )

    async def set_area_defence_mode(self, device_serial: str, group_id: int, mode: int):
        """Set the defence (arm/disarm) mode for an area.

        Args:
            device_serial: Serial of the NVR/device.
            group_id: ID of the area (from ``get_areas()``).
            mode: 0 = disarmed, 1 = armed, 2 = armed-silent.

        Use the convenience wrappers ``arm_area()``, ``arm_area_silent()``,
        and ``disarm_area()`` instead of calling this directly.
        """
        payload = {"groupId": group_id, "mode": mode}
        async with self.client.post(
            f"{self.BASE_URL}/v3/devices/group/{device_serial}/switchDefenceMode",
            json=payload,
        ) as res:
            res_json = await res.json()
        log.debug("Got set defence mode response '%s'", redact(res_json))

        meta = res_json.get("meta", {})
        if meta.get("code") == 70002:
            raise DeviceOffline()
        if meta.get("code") != 200:
            raise ValueError(f"API error setting defence mode: {redact(res_json)}")

        log.info(
            "Set defence mode '%d' for area '%d' on device '%s'",
            mode,
            group_id,
            mask_serial(device_serial),
        )

    async def arm_area(self, device_serial: str, group_id: int, mode: int = 1):
        """Arm an area.

        Args:
            device_serial: Serial of the NVR/device.
            group_id: ID of the area (from ``get_areas()``).
            mode: Arm mode value (default 1). Use 2 for silent arming or call
                  ``arm_area_silent()`` instead.
        """
        await self.set_area_defence_mode(device_serial, group_id, mode)

    async def arm_area_silent(self, device_serial: str, group_id: int, mode: int = 2):
        """Arm an area silently (no beep/alert on the panel).

        Args:
            device_serial: Serial of the NVR/device.
            group_id: ID of the area (from ``get_areas()``).
            mode: Silent arm mode value (default 2).
        """
        await self.set_area_defence_mode(device_serial, group_id, mode)

    async def disarm_area(self, device_serial: str, group_id: int):
        """Disarm an area.

        Args:
            device_serial: Serial of the NVR/device.
            group_id: ID of the area (from ``get_areas()``).
        """
        await self.set_area_defence_mode(device_serial, group_id, 0)

    # ------------------------------------------------------------------

    async def unlock(
        self,
        device_serial: str,
        channel_number: int,
        lock_index: int = 0,
        *,
        isapi: bool = False,
    ):
        """
        Send unlock request.

        The `device_serial`, `channel_number` parameters can be obtained from `get_devices()` and/or `get_cameras()`.
        Pay special attention to `locks` item in `get_devices()` response. Not only it tells you which cameras
        has "unlock capability". Also if there is more than one lock connected to a door station,
        you can specify `lock_index` parameter to control which lock to open. The `lock_index` starts with zero!
        Set `isapi` to the `isapi` item of `get_devices()` response, the app unlocks such devices by ISAPI.

        Raises:
            UnlockError: if the device rejected the unlock command. This has been observed to happen
                while the outer response envelope still reports success (`meta.code` 200) - e.g. when
                the physical device has a concurrent connectivity problem. Callers should not assume
                the door was actually unlocked unless this call returns without raising.
        """
        if isapi:
            door = lock_index + 1
            try:
                await self._isapi(
                    device_serial,
                    f"PUT /ISAPI/AccessControl/RemoteControl/door/{door}",
                    " <RemoteControlDoor>"
                    f"<channelNo>{channel_number}</channelNo>"
                    "<cmd>open</cmd>"
                    "<controlType>monitor</controlType>"
                    "</RemoteControlDoor>",
                    api_key="100044",
                    channel=channel_number,
                )
            except IsapiError as exc:
                raise UnlockError(str(exc)) from exc
            log.info(
                "Unlocked device '%s' channel '%d' door '%d' by ISAPI",
                mask_serial(device_serial),
                channel_number,
                door,
            )
            return

        async with self.client.put(
            f"{self.BASE_URL}/v3/devconfig/v1/call/{device_serial}/{channel_number}/remote/unlock?srcId=1&lockId={lock_index}&userType=0"
        ) as res:
            res_json = await res.json()
        log.debug("Got unlock response '%s'", redact(res_json))

        meta = res_json.get("meta") or {}
        if meta.get("code") != 200 or "data" not in res_json:
            raise UnlockError(f"Unexpected unlock response: {redact(res_json)!r}")

        try:
            data = json.loads(res_json["data"])
            rc = data["rc"]
        except (TypeError, ValueError, KeyError) as exc:
            raise UnlockError(
                f"Malformed unlock response data: {redact(res_json['data'])!r}"
            ) from exc

        # Empirically, "rc" 1 means the command was actually relayed to and executed by the
        # physical device. Other values (e.g. 14) have been observed together with concurrent
        # "device network abnormal" (meta.code 2009) responses from get_call_status() for the
        # same device, even though this unlock response's own "meta.code" still reported 200.
        # The exact meaning of every "rc" value is not documented anywhere; treat anything but
        # 1 as a failure until proven otherwise.
        if rc != 1:
            raise UnlockError(f"Device rejected unlock command: {redact(data)!r}")

        log.info(
            "Unlocked device '%s' channel '%d' lock_index '%d'",
            mask_serial(device_serial),
            channel_number,
            lock_index,
        )

    # ------------------------------------------------------------------
    # Relays, alarm and scenes of indoor stations (ISAPI relayed by the cloud)
    # ------------------------------------------------------------------

    async def get_relays(self, device_serial: str, count: int) -> list[dict]:
        """
        Get relays of an indoor station.

        The `count` is the `relays` item of `get_devices()` response.

        Each relay has `id`, `name` (may be empty), `is_on` (None if the device doesn't know)
        and `duration` - the number of seconds after which the relay turns itself off,
        0 if it stays on.
        """
        cond = {
            "searchID": uuid.uuid4().hex,
            "maxResults": count,
            "searchResultPosition": 0,
            "outputModuleNo": 0,
        }
        res = await self._isapi(
            device_serial,
            "POST /ISAPI/SecurityCP/status/outputStatus?format=json",
            json.dumps({"OutputCond": cond}),
            api_key="100067",
        )
        try:
            outputs = [item["Output"] for item in res["OutputSearch"]["OutputList"]]
            return [
                {
                    # the app controls relays by their position in the list too
                    "id": position,
                    "name": output.get("name") or "",
                    "is_on": {"on": True, "off": False}.get(output.get("status")),
                    "duration": (
                        0
                        if output.get("durationConstOutputEnable")
                        else int(output.get("duration") or 0)
                    ),
                }
                for position, output in enumerate(outputs)
            ]
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            raise IsapiError(f"Unexpected relay status: {res!r}") from exc

    async def set_relay(self, device_serial: str, relay_id: int, is_on: bool):
        """Turn a relay of an indoor station on or off."""
        await self._isapi(
            device_serial,
            f"PUT /ISAPI/SecurityCP/control/outputs/{relay_id}?format=json",
            json.dumps({"OutputsCtrl": {"switch": "open" if is_on else "close"}}),
            api_key="100014",
        )
        log.info("Set relay '%d' of device '%s'", relay_id, mask_serial(device_serial))

    async def get_intercom_capabilities(self, device_serial: str) -> dict:
        """Find out if an intercom has an alarm and scenes."""
        res = await self._isapi(device_serial, "GET /ISAPI/VideoIntercom/capabilities")
        return {
            "alarm": res.get("isSupportAlarmControlByPhone") == "true",
            "scenes": res.get("isSupportSceneManage") == "true",
        }

    async def is_alarm_armed(self, device_serial: str) -> bool:
        """Get the alarm state of an indoor station."""
        res = await self._isapi(
            device_serial, "GET /ISAPI/SecurityCP/AlarmControlByPhone", " "
        )
        try:
            return {"setupAlarm": True, "closeAlarm": False}[res["commandType"]]
        except KeyError as exc:
            raise IsapiError(f"Unexpected alarm state: {res!r}") from exc

    async def set_alarm_armed(self, device_serial: str, is_armed: bool):
        """Arm or disarm the alarm of an indoor station, see also `set_scene()`."""
        command = "setupAlarm" if is_armed else "closeAlarm"
        await self._isapi(
            device_serial,
            "PUT /ISAPI/SecurityCP/AlarmControlByPhone",
            " <AlarmControlByPhoneCfg>"
            f"<commandType>{command}</commandType>"
            "</AlarmControlByPhoneCfg>",
        )
        log.info("Sent '%s' to device '%s'", command, mask_serial(device_serial))

    async def get_scene(self, device_serial: str) -> int:
        """Get the scene of an indoor station: 1 = stay, 2 = away, 3 = sleep, 4 = custom."""
        res = await self._isapi(
            device_serial, "GET /ISAPI/VideoIntercom/scene/nowMode?format=json"
        )
        try:
            if "nowMode" in res:
                # some firmwares answer with a scene name, e.g. DS-KH6320-WTE1 V2.1.2 (#87)
                return {"atHome": 1, "goOut": 2, "goToBed": 3, "custom": 4}[
                    res["nowMode"]
                ]
            return int(res["SceneNowMode"]["sceneId"])
        except (KeyError, TypeError, ValueError) as exc:
            raise IsapiError(f"Unexpected scene: {res!r}") from exc

    async def set_scene(self, device_serial: str, scene_id: int):
        """Set the scene of an indoor station, i.e. which zones are guarded when armed."""
        await self._isapi(
            device_serial,
            "PUT /ISAPI/VideoIntercom/scene/nowMode?format=json",
            json.dumps({"SceneNowMode": {"sceneId": scene_id}}),
        )
        log.info("Set scene '%d' of device '%s'", scene_id, mask_serial(device_serial))

    async def _isapi(
        self,
        device_serial: str,
        request: str,
        body: str = "",
        api_key: str = "",
        channel: int | None = None,
    ) -> dict[str, Any]:
        """
        Send an ISAPI request to a device through the cloud.

        The cloud has two endpoints for this (with and without `api_key`).
        Use the same one as the app does for given request.
        """
        data = f"{request}\r\n{body}"
        if api_key:
            url = f"{self.BASE_URL}/v3/userdevices/v1/isapi"
            form = {"deviceSerial": device_serial, "apiKey": api_key, "apiData": data}
            if channel is not None:
                form["channelNo"] = str(channel)
        else:
            url = f"{self.BASE_URL}/api/device/isapi"
            form = {
                "subSerial": device_serial,
                "cmdId": "19713",
                "transmissionData": data,
            }
        log.debug(
            "Sending ISAPI request %r to device '%s'",
            redact(data),
            mask_serial(device_serial),
        )
        async with self.client.post(url, data=form, timeout=self.ISAPI_TIMEOUT) as res:
            text = await res.text()
        log.debug("Got response %r to ISAPI request '%s'", redact(text), request)
        try:
            res_json = json.loads(text)
        except ValueError as exc:
            raise IsapiError(
                f"Malformed cloud response: {mask_serials(text)!r}"
            ) from exc

        if api_key:
            is_ok = (res_json.get("meta") or {}).get("code") == 200
        else:
            is_ok = str(res_json.get("resultCode")) == "0"
        if not is_ok:
            raise IsapiError(f"ISAPI request '{request}' failed: {redact(res_json)!r}")

        parsed = self._parse_isapi(res_json.get("data"))
        self._check_isapi_status(request, parsed)
        return parsed

    @classmethod
    def _check_isapi_status(cls, request, parsed):
        for key in ("errorMsg", "errorCode"):
            if message := cls.ISAPI_ERROR_MESSAGES.get(str(parsed.get(key))):
                raise IsapiError(message)
        status = parsed.get("statusCode")
        # every write is confirmed by the device, reads have the status only if they fail
        if str(status) != "1" and (status is not None or request.startswith("PUT")):
            raise IsapiError(
                f"Device rejected ISAPI request '{request}': {redact(parsed)!r}"
            )

    @staticmethod
    def _parse_isapi(data) -> dict[str, Any]:
        """Parse JSON, or direct children of the XML root (no request needs more)."""
        try:
            if data.lstrip().startswith("<"):
                root = ElementTree.fromstring(data.strip())
                return {el.tag.split("}")[-1]: (el.text or "").strip() for el in root}
            parsed = json.loads(data)
        except (AttributeError, ValueError, ElementTree.ParseError) as exc:
            raise IsapiError(f"Malformed ISAPI response: {redact(data)!r}") from exc
        if not isinstance(parsed, dict):
            raise IsapiError(f"Malformed ISAPI response: {redact(data)!r}")
        return parsed

    # ------------------------------------------------------------------

    async def get_snapshot(
        self,
        device_serial: str,
        channel_number: int,
        is_encrypted: bool = False,
        verification_code: str | None = None,
    ) -> bytes:
        """
        Ask the device to capture a still image via the cloud and return it (JPEG bytes).

        Use `is_encrypted` from `get_devices()`. Encrypted devices ("Image and Video Encryption")
        return an encrypted image, which is decrypted with `verification_code` (printed on the
        device label, usually 6 upper-case letters).

        The device uploads the image on request, so this takes a few seconds. The Hik-Connect app
        itself requests a new capture at most once per 10 minutes per channel.

        Raises:
            SnapshotError: if the capture failed or the image cannot be decrypted.
        """
        async with self.client.put(
            f"{self.BASE_URL}/v3/devices/security/capture",
            params={
                "deviceSerial": device_serial,
                "channelNo": channel_number,
                "isEncrypted": int(is_encrypted),
            },
        ) as res:
            res_json = await res.json()
        log.debug("Got capture response '%s'", redact(res_json))

        meta = res_json.get("meta") or {}
        pic_url = (res_json.get("captureInfo") or {}).get("picUrl")
        if meta.get("code") != 200 or not pic_url:
            raise SnapshotError(f"Unexpected capture response: {redact(res_json)!r}")

        # picUrl points to a storage server, do not leak the session there
        async with self._call_status_client.get(
            pic_url, headers=self._headers_without_session()
        ) as res:
            image = await res.read()
        log.info(
            "Got snapshot of device '%s' channel '%d' (%d bytes)",
            mask_serial(device_serial),
            channel_number,
            len(image),
        )

        if not image.startswith(self.ENCRYPTED_IMAGE_MAGIC):
            return image
        if not verification_code:
            raise SnapshotError(
                "Image is encrypted, device verification code is required."
            )
        return self.decrypt_image(image, verification_code)

    ENCRYPTED_IMAGE_MAGIC = b"hikencode"

    @staticmethod
    def decrypt_image(image: bytes, verification_code: str) -> bytes:
        """
        Decrypt an image encrypted by the device ("Image and Video Encryption").

        Layout: 48-byte header starting with b"hikencode", then AES-128-CBC ciphertext. Key is
        the verification code zero-padded to 16 bytes, IV is "01234567" zero-padded to 16 bytes,
        PKCS#7 padding. Reverse-engineered from the Hik-Connect app.
        """
        key = verification_code.encode("utf-8")[:16].ljust(16, b"\0")
        iv = b"01234567".ljust(16, b"\0")
        decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        unpadder = padding.PKCS7(128).unpadder()
        try:
            padded = decryptor.update(image[48:]) + decryptor.finalize()
            decrypted = unpadder.update(padded) + unpadder.finalize()
        except ValueError as exc:
            raise SnapshotError(
                "Unable to decrypt image, wrong verification code?"
            ) from exc
        if not decrypted.startswith(b"\xff\xd8"):
            raise SnapshotError(
                "Decrypted image is not a JPEG, wrong verification code?"
            )
        return decrypted

    async def live_stream(
        self,
        device_serial: str,
        channel: int,
        *,
        main_stream: bool = True,
        verification_code: str | None = None,
    ) -> AsyncIterator[Frame]:
        """
        Yield live video frames (H.264/H.265 access units) relayed by the cloud.

        Runs until the consumer stops iterating; reconnects when the stream dies (the cloud
        cuts it after about 30 minutes), keeping `Frame.pts` continuous. `verification_code`
        decrypts the video of devices with "Image and Video Encryption" enabled.

        Raises:
            StreamError: if the stream cannot be opened in several consecutive attempts.
        """
        self._check_verification_code(device_serial, verification_code)
        get_target = partial(
            self._get_stream_target, device_serial, channel, main_stream
        )
        name = f"{device_serial}/{channel}"
        async with aclosing(stream.live(get_target, name, verification_code)) as frames:
            async for frame in frames:
                yield frame

    def _check_verification_code(
        self, device_serial: str, verification_code: str | None
    ):
        # the app plays only if md5(md5(code)) is the encryptPwd of the device (ias.java)
        encrypt_pwd = self._encrypt_pwds.get(device_serial)
        if not verification_code or not encrypt_pwd:
            return
        md5 = hashlib.md5(verification_code.encode("utf-8")).hexdigest()
        matches = hashlib.md5(md5.encode()).hexdigest() == encrypt_pwd.lower()
        log.debug("Verification code matches the device: %s", matches)
        if not matches and device_serial not in self._code_mismatch_warned:
            self._code_mismatch_warned.add(device_serial)
            log.warning(
                "Verification code does not match the device '%s'",
                mask_serial(device_serial),
            )

    async def _get_stream_target(
        self, device_serial: str, channel: int, main_stream: bool
    ) -> stream.StreamTarget:
        vtm, public_key = await self._get_stream_servers(device_serial, channel)

        async with self.client.get(
            f"{self.BASE_URL}/v3/userdevices/v1/cameras/info?deviceSerial={device_serial}"
        ) as res:
            res_json = await res.json()
        log.debug("Got camera list response '%s'", redact(res_json))
        biz = next(
            (
                camera.get("streamBizUrl")
                for camera in res_json.get("cameraInfos") or []
                if camera.get("channelNo") == channel
            ),
            None,
        )

        # tokens are single-use: one for the ECDH attempt, one for the plain fallback
        tokens = await self._get_stream_tokens(2)

        host, port = vtm["domain"], int(vtm["port"])
        urls = [
            f"ysproto://{host}:{port}/live?dev={device_serial}&chn={channel}"
            f"&stream={1 if main_stream else 2}&cln=55&isp=0&auth=1&ssn={token}"
            f"{'&' + biz if biz else ''}&vip=0&timestamp={int(time.time() * 1000)}"
            for token in tokens
        ]
        return stream.StreamTarget(
            host,
            port,
            urls,
            b64decode(public_key["key"]) if public_key.get("key") else None,
            int(public_key.get("version") or 1),
        )

    async def _get_stream_tokens(self, count: int) -> list[str]:
        async with self.client.post(
            f"{self.BASE_URL}/api/user/token/get",
            # the app copies the session ID into form bodies (CommonParamInterceptor),
            # some regional servers ignore the header here
            data={
                "sessionId": self.client.headers.get("sessionId", ""),
                "featureCode": _HikConnectClient.FEATURE_CODE,
                "count": count,
            },
        ) as res:
            res_json = await res.json(content_type=None)
        tokens = res_json.get("tokenArray") or []
        log.debug("Got %d stream tokens", len(tokens))
        if not tokens:
            raise StreamError(f"Unable to get stream tokens: {redact(res_json)!r}")
        return tokens

    @asynccontextmanager
    async def talk(self, device_serial: str, channel: int) -> AsyncIterator[Talk]:
        """
        Open a two-way audio session with a device through the cloud TTS server.

        Use as `async with api.talk(serial, channel) as session:`. `session.codec` is the codec
        announced by the device (`hikconnect.talk.CODECS`, mostly 1 = G.711 µ-law 8 kHz);
        `session.send()` takes audio already encoded in it, `session.received()` yields the
        device's audio. Use channel 0 to talk to an NVR itself.

        Raises:
            StreamError: if the device has no TTS server or the server refuses the talk.
        """
        tts = await self._get_tts_server(device_serial)
        port = int(tts["port"])
        # the app puts the resolved address of the domain into the URL (IntercomCore)
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(
                tts["domain"], port, type=socket.SOCK_STREAM
            )
        except OSError as exc:
            raise StreamError(f"Unable to resolve TTS server: {exc!r}") from exc
        host = infos[0][4][0]
        token = (await self._get_stream_tokens(1))[0]
        url = (
            f"tts://{f'[{host}]' if ':' in host else host}:{port}/talk?dev={device_serial}"
            f"&chann={channel}&encodetype=1&authssn={token}&cln=55&talktype=0"
        )
        async with await open_talk(host, port, url) as session:
            yield session

    async def _get_tts_server(self, device_serial: str) -> dict:
        limit, offset, tts = 50, 0, None
        while True:
            async with self.client.get(
                f"{self.BASE_URL}/v3/userdevices/v1/devices/pagelist?groupId=-1&limit={limit}&offset={offset}&filter=TTS"
            ) as res:
                res_json = await res.json(content_type=None)
            log.debug("Got talk server list response '%s'", redact(res_json))
            tts = (res_json.get("TTS") or res_json.get("ttsInfos") or {}).get(
                device_serial
            )
            offset += limit
            if tts or not (res_json.get("page") or {}).get("hasNext"):
                break
        if not tts or not tts.get("domain") or not tts.get("port"):
            raise StreamError(
                f"Device '{mask_serial(device_serial)}' has no cloud talk server: {redact(res_json)!r}"
            )
        return tts

    async def _get_stream_servers(self, device_serial: str, channel: int):
        """Return VTM server address and ECDH public key (may be empty) of a device."""
        vtm, public_key, res_json = None, {}, {}  # type: dict | None, dict, dict
        limit, offset = 50, 0
        while not vtm and not public_key:
            async with self.client.get(
                f"{self.BASE_URL}/v3/userdevices/v1/devices/pagelist?groupId=-1&limit={limit}&offset={offset}&filter=VTM,TTS"
            ) as res:
                res_json = await res.json()
            log.debug("Got stream server list response '%s'", redact(res_json))
            vtm = (res_json.get("VTM") or {}).get(device_serial)
            tts = res_json.get("TTS") or res_json.get("ttsInfos") or {}
            public_key = (tts.get(device_serial) or {}).get("publicKey") or {}
            offset += limit
            if not (res_json.get("page") or {}).get("hasNext"):
                break

        if not vtm:
            async with self.client.get(
                f"{self.BASE_URL}/v3/streaming/vtm/{device_serial}/{channel}"
            ) as res:
                res_json = await res.json()
            log.debug("Got stream server response '%s'", redact(res_json))
            vtm = res_json.get("streamServerConfig")
        if not vtm or not vtm.get("domain") or not vtm.get("port"):
            raise StreamError(
                f"Device '{mask_serial(device_serial)}' has no cloud stream server: {redact(res_json)!r}"
            )
        log.info(
            "Got stream server for device '%s', ECDH key: %s",
            mask_serial(device_serial),
            "yes" if public_key else "no",
        )
        return vtm, public_key

    async def get_call_status(
        self, device_serial: str, *, isapi: bool = False, channel_number: int = 1
    ):
        """
        Get call status of an intercom.

        Set `isapi` to the `isapi` item of `get_devices()` response, the app asks such devices
        by ISAPI on the `channel_number` of the camera, see `get_cameras()`.
        """
        if isapi:
            try:
                isapi_res = await self._isapi(
                    device_serial,
                    "GET /ISAPI/VideoIntercom/callerInfo?format=json",
                    api_key="100112",
                    channel=channel_number,
                )
            except IsapiError as exc:
                # The app asks only after a ring push and shows no call on any error. Devices
                # answer "Invalid Operation" when no call is in progress (issue #86).
                if "invalidOperation" not in str(exc):
                    raise
                log.debug(
                    "Device '%s' has no call to report by ISAPI: %s",
                    mask_serial(device_serial),
                    exc,
                )
                return {"status": self.CALL_STATUS_MAPPING[1], "info": {}}
            caller_info = isapi_res.get("CallerInfo")
            if not isinstance(caller_info, dict):
                raise IsapiError(f"Unexpected caller info: {redact(isapi_res)!r}")
            log.info(
                "Got call status for device '%s' by ISAPI", mask_serial(device_serial)
            )
            return self._parse_call_status(caller_info.get("status"), caller_info)

        session_id = self.client.headers.get("sessionId")
        if session_id is None:
            raise DeviceOffline()

        # This endpoint requires authentication in query parameters and rejects
        # the usual headers. Do not mutate the shared client: Home Assistant
        # polls call status concurrently with authenticated device requests.
        async with self._call_status_client.get(
            f"{self.BASE_URL}/v3/devconfig/v1/call/{device_serial}/status",
            params={
                "sessionId": session_id,
                "clientType": "55",
                "lang": "en-US",
                "featureCode": _HikConnectClient.FEATURE_CODE,
            },
        ) as res:
            res_json = await res.json()

        log.debug("Got call status response '%s'", redact(res_json))
        log.info("Got call status for device '%s'", mask_serial(device_serial))

        meta = res_json.get("meta") or {}
        code = meta.get("code")
        if code in (2003, 2009):
            raise DeviceOffline()
        if code != 200 or "data" not in res_json:
            raise DeviceOffline()

        if not res_json["data"]:
            # the API returns empty data when no call is in progress
            return {"status": self.CALL_STATUS_MAPPING[1], "info": {}}

        data = json.loads(res_json["data"])
        caller_info = data.get("callerInfo") or {}
        # the app takes the status from the caller info if "verFlag" is 1, some firmwares
        # send it only in "callStatus" (issue #90)
        status = caller_info.get("status") if data.get("verFlag") == 1 else None
        return self._parse_call_status(status or data.get("callStatus"), caller_info)

    def _parse_call_status(self, raw_status, caller_info):
        try:
            status = self.CALL_STATUS_MAPPING[raw_status]
        except KeyError:
            log.warning("Unknown call status: %s", raw_status)
            status = "unknown"

        info = {}
        for in_key, out_key in self.CALL_INFO_MAPPING.items():
            try:
                info[out_key] = caller_info[in_key]
            except KeyError:
                # normally we would log warning, but it seems to be pretty common situation:
                # https://github.com/tomasbedrich/home-assistant-hikconnect/issues/4#issuecomment-1022526060
                log.debug("Missing caller info key: %s", in_key)

        return {
            "status": status,
            "info": info,
        }

    async def answer_call(
        self, device_serial: str, *, isapi: bool = False, channel_number: int = 1
    ):
        """
        Send answer call request.

        The `device_serial` parameter can be obtained from `get_devices()` and/or `get_cameras()`.
        Set `isapi` to the `isapi` item of `get_devices()` response, the app sends such devices
        the call signal by ISAPI on the `channel_number` of their first camera.

        Raises:
            CallError: if the device rejected the command.
        """
        await self._call_operation(device_serial, 2, "answer", isapi, channel_number)

    async def cancel_call(
        self, device_serial: str, *, isapi: bool = False, channel_number: int = 1
    ):
        """Send cancel (reject) call request, see `answer_call()`."""
        await self._call_operation(device_serial, 3, "reject", isapi, channel_number)

    async def hangup_call(
        self, device_serial: str, *, isapi: bool = False, channel_number: int = 1
    ):
        """Send hangup call request, see `answer_call()`."""
        await self._call_operation(device_serial, 5, "hangUp", isapi, channel_number)

    async def _call_operation(
        self, device_serial, cmd_id, cmd_type, isapi, channel_number
    ):
        handler = self._username or ""
        if isapi:
            signal = {"channelID": 0, "cmdType": cmd_type, "sessionId": handler}
            try:
                await self._isapi(
                    device_serial,
                    "PUT /ISAPI/VideoIntercom/callSignal?format=json",
                    json.dumps({"CallSignal": signal}, separators=(",", ":")),
                    api_key="100113",
                    channel=channel_number,
                )
            except IsapiError as exc:
                raise CallError(str(exc)) from exc
            log.info(
                "Sent call signal '%s' to device '%s' by ISAPI",
                cmd_type,
                mask_serial(device_serial),
            )
            return

        async with self.client.put(
            f"{self.BASE_URL}/v3/devconfig/v1/call/{device_serial}/operation",
            params={"cmdId": cmd_id, "handler": handler},
        ) as res:
            res_json = await res.json()
        log.debug("Got call operation '%s' response '%s'", cmd_type, redact(res_json))
        # the app requires "rc" 1 like for unlock
        try:
            rc = json.loads(res_json["data"])["rc"]
        except (TypeError, ValueError, KeyError) as exc:
            raise CallError(
                f"Unexpected call operation response: {redact(res_json)!r}"
            ) from exc
        if rc != 1:
            raise CallError(
                f"Device rejected call operation '{cmd_type}': {redact(res_json)!r}"
            )
        log.info(
            "Sent call operation '%s' to device '%s'",
            cmd_type,
            mask_serial(device_serial),
        )

    def push(
        self,
        on_message: Callable[[dict], None],
        state: dict | None = None,
        on_state: Callable[[dict], None] | None = None,
    ) -> Push:
        """
        Receive push messages of the account, run `Push.run()` to connect.

        Keep `state` from `on_state` between restarts, otherwise the cloud creates a new push
        client each time, see `Push`. Messages can be parsed by `push.parse_message()`.
        """

        async def refresh():
            await self.refresh_login()
            self._push_refreshed_at = time.monotonic()

        async def credentials():
            if not self._push_registered:
                await refresh()
            if (
                not await self.register_push()
                and time.monotonic() - self._push_refreshed_at >= PUSH_REFRESH_INTERVAL
            ):
                # a login right after the previous push connection ended can lose the
                # registration, the LBS then rejects with 10005 (home-assistant-hikconnect#90)
                log.info("Refreshing the session to register the push again")
                await refresh()
                await self.register_push()
            host, port = await self.get_push_server()
            # ezdevsdk_mobile_init, the app sends its hardware code also as the featureCode
            client = _HikConnectClient
            subserial = f"MOBILE:{client.APP_ID}:{self._user_id}:{client.FEATURE_CODE}"
            return host, port, subserial, self.client.headers["sessionId"]

        return Push(credentials, on_message, state, on_state)

    async def register_push(self) -> bool:
        """
        Update the push registration like the app after a token change (HcPushManager).

        The login and the session refresh register the push already. Return whether the cloud
        accepted it, a failure is only logged.
        """
        async with self.client.put(
            f"{self.BASE_URL}/v3/push/token",
            data={"pushRegisterJson": PUSH_REGISTRATION["pushRegisterJson"]},
        ) as res:
            res_json = await res.json()
        log.debug("Got push registration response '%s'", redact(res_json))
        if res_json.get("meta", {}).get("code") != 200:
            log.warning("Push registration update failed: %s", res_json.get("meta"))
            return False
        return True

    async def get_push_server(self) -> tuple[str, int]:
        """Return host and port of the push LBS server."""
        async with self.client.get(
            f"{self.BASE_URL}/v3/configurations/system/info"
        ) as res:
            res_json = await res.json()
        log.debug("Got system info response '%s'", redact(res_json))
        try:
            info = res_json["systemConfigInfo"]
            return info["pushDasDomain"], int(info["pushDasPort"])
        except (KeyError, TypeError, ValueError) as e:
            raise PushError("Unable to parse the push server from system info") from e

    @staticmethod
    def _decode_jwt_expiration(jwt):
        # decode JWT manually because of PyJWT version incompatibility with HomeAssistant
        parts = jwt.split(".")
        claims_raw = parts[1]
        missing_padding = len(claims_raw) % 4
        if missing_padding:
            claims_raw += "=" * (4 - missing_padding)
        claims_json_raw = urlsafe_b64decode(claims_raw)
        claims = json.loads(claims_json_raw)
        return datetime.datetime.fromtimestamp(claims["exp"])

    async def __aenter__(self):
        await self.client.__aenter__()
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        await self.client.__aexit__(exc_type, exc_val, exc_tb)
        await self._call_status_client.close()

    async def close(self):
        await self.client.close()
        await self._call_status_client.close()
