# pylint: disable=too-many-lines
import asyncio
import json
import logging
import re
from base64 import b64decode, b64encode
from typing import Any

import pytest
import yarl
from aioresponses import aioresponses
from cryptography.hazmat.primitives import padding, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from hikconnect.api import (
    PUSH_REFRESH_INTERVAL,
    DeviceOffline,
    HikConnect,
    LoginError,
    UnlockError,
)
from hikconnect.exceptions import CallError, CaptchaRequired, IsapiError, SnapshotError

pytestmark = pytest.mark.asyncio


@pytest.fixture
async def api():
    api = HikConnect()
    yield api
    await api.close()


FEATURE_CODE = "4f41243847da693a4f356c0486114bc6"
TERMINAL_NAME = "SG9tZSBBc3Npc3RhbnQ="  # base64 "Home Assistant"
LOGIN_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def mock_login_v6(mock, payload, base="https://api.hik-connect.com", **kwargs):
    public_key = LOGIN_KEY.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    mock.get(
        f"{base}/v3/users/publickey",
        payload={"meta": {"code": 200}, "publicKey": b64encode(public_key).decode()},
    )
    mock.post(f"{base}/v3/users/login/v6", payload=payload, **kwargs)


@pytest.fixture
def valid_login_response():
    """Return anonymized login response with real structure and fields."""
    return {
        "isolate": False,
        "loginTerminalStatus": {"terminalBinded": "0", "terminalOpened": "0"},
        "loginUser": {
            "userId": "foobar",
            "username": "foobar",
            "phone": None,
            "email": "foobar@example.com",
            "confusedPhone": None,
            "confusedEmail": "foo***@example.com",
            "customno": "1234567",
            "areaId": 118,
            "needTrans": False,
            "transferringToStandaloneRegion": False,
            "userCode": "abcdef1234567890",
            "avatarPath": None,
            "contact": None,
            "category": 0,
            "homeTitle": None,
            "location": "110101",
            "regDate": "2020-01-01 10:00:00",
            "langType": "en_US",
            "msgStatus": 0,
        },
        "meta": {"code": 200, "message": "操作成功", "moreInfo": None},
        "hcGvIsolate": False,
        "telphoneCode": "420",
        "loginArea": {
            "apiDomain": "apiieu.hik-connect.com",
            "webDomain": "ieu.hik-connect.com",
            "areaName": "Czech",
            "areaId": 118,
        },
        "loginSession": {
            # anonymized, but valid JWTs - because they are parsed to get the expiration date
            "sessionId": "eyJhbGciOiJIUzM4NCJ9.eyJhdWQiOiJmb29iYXIiLCJpc3MiOiJ5c2F1dGgiLCJleHAiOjE2MzE2OTk3NTUsImlhdCI6MTYzMTYxMzM1NSwic3ViIjoicyIsImN0IjoiNTUiLCJ0ZCI6MTYzMTYxMzQxNTAzMSwicyI6ImZvb2JhciIsImNuIjoiQW5kcm9pZCBTREsgYnVpbHQgZm8ifQ.XWXdIyAfb5Xiio8YWPR8Ab4-pI-ESVzZTR6AX4lcEz1IiqeZsKooZLkCPcs4mIMw",
            "rfSessionId": "eyJhbGciOiJIUzM4NCJ9.eyJhdWQiOiJmb29iYXIiLCJpc3MiOiJ5c2F1dGgiLCJleHAiOjE2MzkzODkzNTUsImlhdCI6MTYzMTYxMzM1NSwic3ViIjoicmYiLCJjdCI6IjU1IiwicyI6ImZvb2JhciIsImNuIjoiQW5kcm9pZCBTREsgYnVpbHQgZm8ifQ.bZB0YPtBbjBMNNKwt6d_DxO5_ju5OLFmv__TAFevDXNH22y_QRuR2M68jOHMXGwm",
        },
    }


@pytest.fixture
def refresh_login_response():
    return {
        "sessionInfo": {
            # anonymized, but valid JWTs - because they are parsed to get the expiration date
            "sessionId": "eyJhbGciOiJIUzM4NCJ9.eyJhdWQiOiJmb29iYXIiLCJpc3MiOiJ5c2F1dGgiLCJleHAiOjE2MzE2OTk3NTUsImlhdCI6MTYzMTYxMzM1NSwic3ViIjoicyIsImN0IjoiNTUiLCJ0ZCI6MTYzMTYxMzQxNTAzMSwicyI6ImZvb2JhciIsImNuIjoiQW5kcm9pZCBTREsgYnVpbHQgZm8ifQ.XWXdIyAfb5Xiio8YWPR8Ab4-pI-ESVzZTR6AX4lcEz1IiqeZsKooZLkCPcs4mIMw",
            "refreshSessionId": "eyJhbGciOiJIUzM4NCJ9.eyJhdWQiOiJmb29iYXIiLCJpc3MiOiJ5c2F1dGgiLCJleHAiOjE2MzkzODkzNTUsImlhdCI6MTYzMTYxMzM1NSwic3ViIjoicmYiLCJjdCI6IjU1IiwicyI6ImZvb2JhciIsImNuIjoiQW5kcm9pZCBTREsgYnVpbHQgZm8ifQ.bZB0YPtBbjBMNNKwt6d_DxO5_ju5OLFmv__TAFevDXNH22y_QRuR2M68jOHMXGwm",
        },
        "isolate": False,
        "meta": {"code": 200, "message": "............", "moreInfo": None},
        "hcGvIsolate": False,
    }


class TestLogin:
    def _login_response_callback(
        self, url, **kwargs
    ):  # pylint: disable=unused-argument
        data = dict(kwargs["data"])
        password = LOGIN_KEY.decrypt(b64decode(data.pop("password")), PKCS1v15())
        password_md5, timestamp = password.decode().split(",")
        assert password_md5 == "bf41b974714299201b377a9ab78cf293"
        assert timestamp.isdigit()
        # the fields of the app (j1n.l, UserApi.loginV6), redirect only after code 1100
        assert data == {
            "account": "username",
            "featureCode": FEATURE_CODE,
            "cuName": TERMINAL_NAME,
            "longitude": "",
            "latitude": "",
            "smsToken": "",
            "redirect": "",
            "pushRegisterJson": '[{"channel":99}]',
            "pushExtJson": '{"language":"default"}',
            "msgType": "0",
            "supportSelectRegion": "false",
            "checkSign": "true",
        }

    async def test_successful_login(self, api, valid_login_response):
        with aioresponses() as mock:
            mock_login_v6(
                mock, valid_login_response, callback=self._login_response_callback
            )
            assert api.login_valid_until is None
            await api.login("username", "password-utf-8-žluťoučký")
            assert api.login_valid_until is not None
            assert (
                api.is_refresh_login_needed()
            ), "Should be True because of old timestamp"
        assert api.client.headers["userId"] == "foobar"

    async def test_login_logs_no_secrets(
        self, api, valid_login_response, refresh_login_response, caplog
    ):
        caplog.set_level(logging.DEBUG)
        with aioresponses() as mock:
            mock_login_v6(mock, valid_login_response)
            await api.login("foobar@example.com", "password")
            mock.put(
                f"{api.BASE_URL}/v3/apigateway/login", payload=refresh_login_response
            )
            await api.refresh_login()
        assert "Got login v6 response" in caplog.text
        for secret in (
            valid_login_response["loginSession"]["sessionId"],
            valid_login_response["loginSession"]["rfSessionId"],
            refresh_login_response["sessionInfo"]["refreshSessionId"],
            "foobar@example.com",
            "abcdef1234567890",  # userCode
        ):
            assert secret not in caplog.text

    async def test_app_headers(self, api, valid_login_response):
        """The headers of the app 7.0.220.1028 (rng.a, a03), the user ID after login."""
        with aioresponses() as mock:
            mock_login_v6(mock, valid_login_response)
            await api.login("username", "password")
        headers = api.client.headers
        assert headers["clientType"] == "55"
        assert headers["clientVersion"] == "7.0.220.1028"
        assert headers["appId"] == "HikConnect2022"
        assert headers["customno"] == "1000002"
        assert re.fullmatch("[0-9a-f]{32}", headers["featureCode"])
        assert headers["userId"] == "foobar"

    async def test_login_v2_without_public_key(self, api, valid_login_response):
        with aioresponses() as mock:
            mock.get("https://api.hik-connect.com/v3/users/publickey", status=404)
            mock.post(
                "https://api.hik-connect.com/v3/users/login/v2",
                payload=valid_login_response,
            )
            await api.login("username", "password-utf-8-žluťoučký")
            request = (mock.requests or {})[
                ("POST", yarl.URL("https://api.hik-connect.com/v3/users/login/v2"))
            ][0]
        assert request.kwargs["data"] == {
            "account": "username",
            "password": "bf41b974714299201b377a9ab78cf293",
        }
        assert api.login_valid_until is not None

    @pytest.mark.parametrize("code", [1013, 1226])
    async def test_failed_login(self, api, code):
        with aioresponses() as mock:
            mock_login_v6(mock, {"meta": {"code": code}})
            with pytest.raises(LoginError, match=".*wrong username/password.*"):
                await api.login("username", "wrong_password")
            assert api.login_valid_until is None

    async def test_failed_login_unknown_code(self, api):
        with aioresponses() as mock:
            mock_login_v6(mock, {"meta": {"code": 9998}})
            mock.post(
                "https://api.hik-connect.com/v3/users/login/v2",
                payload={"meta": {"code": 9999, "message": "nope"}},
            )
            with pytest.raises(LoginError, match="Login failed with code 9999: nope"):
                await api.login("username", "password")
            assert api.login_valid_until is None

    async def test_failed_login_captcha(self, api):
        with aioresponses() as mock:
            mock_login_v6(mock, {"meta": {"code": 1015}})
            with pytest.raises(CaptchaRequired, match="needs a CAPTCHA"):
                await api.login("username", "password")
            assert api.login_valid_until is None
            mock.get(
                f"https://api.hik-connect.com/v3/captcha?account=username&featureCode={FEATURE_CODE}",
                body=b"\x89PNG",
            )
            assert await api.get_captcha("username") == b"\x89PNG"
            mock.get(
                f"https://api.hik-connect.com/v3/captcha?account=username&featureCode={FEATURE_CODE}",
                payload={"meta": {"code": 1015}},
            )
            with pytest.raises(LoginError, match="No CAPTCHA image"):
                await api.get_captcha("username")

    async def test_login_v2_with_captcha(self, api, valid_login_response):
        with aioresponses() as mock:
            mock_login_v6(mock, {"meta": {"code": 9998}})
            mock.post(
                "https://api.hik-connect.com/v3/users/login/v2",
                payload=valid_login_response,
            )
            await api.login("username", "password", image_code="ab12")
            (request,) = (mock.requests or {})[
                ("POST", yarl.URL("https://api.hik-connect.com/v3/users/login/v2"))
            ]
        assert request.kwargs["data"]["imageCode"] == "ab12"

    async def test_login_with_captcha(self, api, valid_login_response):
        with aioresponses() as mock:
            mock_login_v6(mock, valid_login_response)
            await api.login("username", "password", image_code="ab12")
            (request,) = (mock.requests or {})[
                ("POST", yarl.URL("https://api.hik-connect.com/v3/users/login/v6"))
            ]
        assert request.kwargs["data"]["imageCode"] == "ab12"
        assert api.login_valid_until is not None

    @pytest.mark.parametrize(
        "code, exception, message",
        [
            (1011, CaptchaRequired, "Wrong CAPTCHA"),
            (1101, CaptchaRequired, "Wrong CAPTCHA"),
            (1015, LoginError, "wrong username/password"),
        ],
    )
    async def test_failed_login_with_captcha(self, api, code, exception, message):
        with aioresponses() as mock:
            mock_login_v6(mock, {"meta": {"code": code}})
            with pytest.raises(exception, match=message) as e:
                await api.login("username", "password", image_code="ab12")
        assert type(e.value) is exception  # pylint: disable=unidiomatic-typecheck

    async def test_failed_login_terminal_binding(self, api):
        with aioresponses() as mock:
            mock_login_v6(mock, {"meta": {"code": 6002}})
            with pytest.raises(LoginError, match=".*terminal binding.*"):
                await api.login("username", "password")

    async def test_switch_api_domain(self, api, valid_login_response):
        with aioresponses() as mock:
            mock_login_v6(
                mock,
                {
                    "meta": {
                        "code": 1100,
                        "message": "客户端需要重定向用户请求域名(海外)",
                        "moreInfo": None,
                    },
                    "loginArea": {
                        "apiDomain": "apiius.hik-connect.com",
                        "webDomain": "ius.hik-connect.com",
                        "areaName": "USA",
                        "areaId": 314,
                    },
                },
            )
            mock_login_v6(
                mock, valid_login_response, base="https://apiius.hik-connect.com"
            )
            assert api.login_valid_until is None
            assert api.BASE_URL == "https://api.hik-connect.com"
            await api.login("username", "password")
            assert api.BASE_URL == "https://apiius.hik-connect.com"
            assert api.login_valid_until is not None
            requests = mock.requests or {}
        # like the app, redirect is set only for the repeated login at the regional domain
        (first,) = requests[
            ("POST", yarl.URL("https://api.hik-connect.com/v3/users/login/v6"))
        ]
        (second,) = requests[
            ("POST", yarl.URL("https://apiius.hik-connect.com/v3/users/login/v6"))
        ]
        assert first.kwargs["data"]["redirect"] == ""
        assert second.kwargs["data"]["redirect"] == "1"

    async def test_switch_api_domain_from_successful_login(
        self, api, valid_login_response
    ):
        with aioresponses() as mock:
            mock_login_v6(mock, valid_login_response)
            await api.login("username", "password")

        assert api.BASE_URL == "https://apiieu.hik-connect.com"
        assert api.login_valid_until is not None

    async def test_refresh_login(self, api, refresh_login_response):
        with aioresponses() as mock:
            mock.put(
                "https://api.hik-connect.com/v3/apigateway/login",
                payload=refresh_login_response,
            )
            assert api.login_valid_until is None
            assert api.is_refresh_login_needed()
            api.client.set_session_id("old-session")
            api._refresh_session_id = (  # pylint: disable=protected-access
                "dummy_refresh_id"
            )
            await api.refresh_login()
            assert api.login_valid_until is not None
            request = (mock.requests or {})[
                ("PUT", yarl.URL("https://api.hik-connect.com/v3/apigateway/login"))
            ][0]
        assert request.kwargs["data"] == {
            "refreshSessionId": "dummy_refresh_id",
            "featureCode": FEATURE_CODE,
            "checkRedirect": "true",
            "cuName": TERMINAL_NAME,
            "pushRegisterJson": '[{"channel":99}]',
            "pushExtJson": '{"language":"default"}',
        }
        # the refresh goes without the session, the other headers as before
        assert "sessionId" not in request.kwargs["headers"]
        assert request.kwargs["headers"]["clientType"] == "55"
        assert (
            api.client.headers["sessionId"]
            == refresh_login_response["sessionInfo"]["sessionId"]
        )


@pytest.fixture
def get_devices_response():
    return {
        "connectionInfos": {
            "D12345678": {
                "localIp": "10.0.0.1",
                "netIp": "81.81.81.81",
                "localRtspPort": 0,
                "netRtspPort": 0,
                "localCmdPort": 9010,
                "netCmdPort": 0,
                "localStreamPort": 9020,
                "netHttpPort": 0,
                "localHttpPort": 0,
                "netStreamPort": 0,
                "netType": 3,
                "wanIp": None,
                "upnp": False,
            }
        },
        "cameraInfos": [],
        "hiddnsInfos": {
            "D12345678": {
                "upnpMappingMode": 0,
                "hiddnsHttpPort": 0,
                "localHiddnsHttpPort": 0,
                "mappingHiddnsHttpPort": 0,
                "mappingHiddnsCmdPort": 0,
                "localHiddnsCmdPort": 0,
                "hiddnsCmdPort": 0,
                "domain": "cas.ys7.com",
            }
        },
        "p2pInfos": {
            "D12345678": [
                {"ip": "34.34.34.34", "port": 6000},
                {"ip": "99.99.99.99", "port": 6000},
            ]
        },
        "alarmNodisturbInfos": {"D12345678": {"alarmEnable": 0, "callingEnable": 0}},
        "kmsInfos": {
            "D12345678": {
                "secretKey": "abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890",
                "version": "101",
            }
        },
        "timePlanInfos": {},
        "statusExtInfos": {"D12345678": {"upgradeAvailable": 0}},
        "meta": {"code": 200, "message": "............", "moreInfo": {}},
        "page": {"offset": 0, "limit": 8, "totalResults": 0, "hasNext": False},
        "statusInfos": {
            "D12345678": {
                "diskNum": 0,
                "globalStatus": 1,
                "pirStatus": 0,
                "isEncrypt": 0,
                "upgradeAvailable": 0,
                "upgradeProcess": 0,
                "upgradeStatus": -1,
                "alarmSoundMode": 0,
                "optionals": {
                    "latestUnbandTime": "1586592421107",
                    "wanIp": "81.81.81.81",
                    "lockNum": '{"1":1,"2":1,"3":2,"4":0,"5":1,"6":1,"7":1,"8":1}',
                    "httpPort": "0",
                    "domain": "D12345678",
                    "OnlineStatus": "1",
                    "cmdPort": "0",
                    "superState": "0",
                    "upnpMappingMode": "0",
                },
            },
        },
        "wifiInfos": {
            "D12345678": {"signal": 75, "address": "10.0.0.1"},
        },
        "switchStatusInfos": {},
        "deviceInfos": [
            {
                "name": "device with locks",
                "deviceSerial": "D12345678",
                "fullSerial": "DS-KH6210-L123456781234567812345678",
                "deviceType": "DS-KH6210-L",
                "devicePicPrefix": "https://devpic.ezvizlife.com/device/image/DVR/",
                "version": "V1.5.1 build 190613",
                "supportExt": '{"11":"0","78":"1","13":"0","26":"4","59":"1","154":"0","1":"0","232":"0","2":"1","233":"0","3":"0","234":9,"4":"0","5":"0","6":"1","7":"0","8":"0","9":"0","30":"0","52":"2","31":"0","10":"1"}',
                "status": 1,
                "userDeviceCreateTime": "2020-10-20 13:11:08",
                "casIp": "eucas.ezvizlife.com",
                "casPort": 6500,
                "channelNumber": 9,
                "hik": True,
                "deviceCategory": "COMMON",
                "deviceSubCategory": "VIS",
                "ezDeviceCapability": '{"264":"1","232":"0","265":"1","233":"0","266":"1","234":1,"268":"1","30":"0","31":"0","262":"1","175":"1","263":"0"}',
                "customType": "DS-KH6210-L",
                "offlineTime": "2021-08-22 10:17:54",
                "offlineNotify": 0,
                "accessPlatform": True,
                "deviceDomain": "D12345678",
                "instructionBook": "http://devpic.ezvizlife.com/device/image/DS-KH6210-L/instruction.jpeg",
                "deviceShareInfo": None,
                "feature": None,
                "riskLevel": 0,
                "offlineTimestamp": 1629627474000,
            },
            {
                "name": "device without locks",
                "deviceSerial": "D66666666",
                "fullSerial": "DS-KH6210-L123456781234567812345678",
                "deviceType": "DS-KH6210-L",
                "devicePicPrefix": "https://devpic.ezvizlife.com/device/image/DVR/",
                "version": "V1.5.1 build 190613",
                "supportExt": '{"11":"0","78":"1","13":"0","26":"4","59":"1","154":"0","1":"0","232":"0","2":"1","233":"0","3":"0","234":9,"4":"0","5":"0","6":"1","7":"0","8":"0","9":"0","30":"0","52":"2","31":"0","10":"1"}',
                "status": 1,
                "userDeviceCreateTime": "2020-10-20 13:11:08",
                "casIp": "eucas.ezvizlife.com",
                "casPort": 6500,
                "channelNumber": 9,
                "hik": True,
                "deviceCategory": "COMMON",
                "deviceSubCategory": "VIS",
                "ezDeviceCapability": '{"264":"1","232":"0","265":"1","233":"0","266":"1","234":1,"268":"1","30":"0","31":"0","262":"1","175":"1","263":"0"}',
                "customType": "DS-KH6210-L",
                "offlineTime": "2021-08-22 10:17:54",
                "offlineNotify": 0,
                "accessPlatform": True,
                "deviceDomain": "D66666666",
                "instructionBook": "http://devpic.ezvizlife.com/device/image/DS-KH6210-L/instruction.jpeg",
                "deviceShareInfo": None,
                "feature": None,
                "riskLevel": 0,
                "offlineTimestamp": 1629627474000,
            },
        ],
    }


async def test_get_devices(api, get_devices_response):
    with aioresponses() as mock:
        mock.get(
            "https://api.hik-connect.com/v3/userdevices/v1/devices/pagelist?groupId=-1&limit=50&offset=0&filter=TIME_PLAN,CONNECTION,SWITCH,STATUS,STATUS_EXT,WIFI,NODISTURB,P2P,KMS,HIDDNS",
            payload=get_devices_response,
        )
        devices = [device async for device in api.get_devices()]
        assert len(devices) == 2
        assert devices[0]["serial"] == "D12345678"
        assert devices[0]["name"] == "device with locks"
        assert devices[0]["type"] == "DS-KH6210-L"
        assert devices[0]["locks"] == {1: 1, 2: 1, 3: 2, 4: 0, 5: 1, 6: 1, 7: 1, 8: 1}
        assert devices[0]["local_ip"] == "10.0.0.1"
        assert devices[0]["wan_ip"] == "81.81.81.81"
        assert devices[0]["is_online"] is True
        assert devices[0]["is_encrypted"] is False
        assert devices[0]["talk"] == 1
        assert devices[0]["wifi_signal"] == 75
        assert devices[0]["update_available"] is False
        # device without connectionInfos/statusInfos/wifiInfos entry
        assert devices[1]["local_ip"] is None
        assert devices[1]["wan_ip"] is None
        assert devices[1]["is_online"] is True
        assert devices[1]["wifi_signal"] is None
        assert devices[1]["update_available"] is None


def _base_device(serial, name, status=None):
    return {
        **({"status": status} if status is not None else {}),
        "name": name,
        "deviceSerial": serial,
        "fullSerial": f"DS-KH6210-L{serial}",
        "deviceType": "DS-KH6210-L",
        "version": "V1.5.1 build 190613",
    }


def _base_response(devices, connection_infos=None, status_infos=None, wifi_infos=None):
    return {
        "deviceInfos": devices,
        "connectionInfos": connection_infos or {},
        "statusInfos": status_infos or {},
        "wifiInfos": wifi_infos or {},
        "page": {"hasNext": False},
        "meta": {"code": 200},
    }


URL = "https://api.hik-connect.com/v3/userdevices/v1/devices/pagelist?groupId=-1&limit=50&offset=0&filter=TIME_PLAN,CONNECTION,SWITCH,STATUS,STATUS_EXT,WIFI,NODISTURB,P2P,KMS,HIDDNS"


async def test_get_devices_offline_wipes_ip_and_signal(api):
    """IP and WiFi signal must be None when device is offline (status != 1)."""
    payload = _base_response(
        devices=[_base_device("D11111111", "offline device", status=0)],
        connection_infos={"D11111111": {"localIp": "10.0.0.5", "netIp": "1.2.3.4"}},
        status_infos={"D11111111": {"globalStatus": 1, "upgradeAvailable": 0}},
        wifi_infos={"D11111111": {"signal": 80, "address": "10.0.0.5"}},
    )
    with aioresponses() as mock:
        mock.get(URL, payload=payload)
        devices = [d async for d in api.get_devices()]
    assert devices[0]["is_online"] is False
    assert devices[0]["local_ip"] is None
    assert devices[0]["wan_ip"] is None
    assert devices[0]["wifi_signal"] is None
    assert devices[0]["update_available"] is False


async def test_get_devices_online_ignores_global_status(api):
    """Online state comes from deviceInfos.status; globalStatus is the arming state."""
    payload = _base_response(
        devices=[_base_device("D55555555", "disarmed device", status=1)],
        connection_infos={"D55555555": {"localIp": "10.0.0.6", "netIp": "1.2.3.5"}},
        status_infos={"D55555555": {"globalStatus": 0, "upgradeAvailable": 0}},
        wifi_infos={"D55555555": {"signal": 70}},
    )
    with aioresponses() as mock:
        mock.get(URL, payload=payload)
        devices = [d async for d in api.get_devices()]
    assert devices[0]["is_online"] is True
    assert devices[0]["local_ip"] == "10.0.0.6"
    assert devices[0]["wan_ip"] == "1.2.3.5"
    assert devices[0]["wifi_signal"] == 70


async def test_get_devices_local_ip_fallback_to_wifi_address(api):
    """local_ip falls back to wifiInfos.address when localIp is 0.0.0.0."""
    payload = _base_response(
        devices=[_base_device("D22222222", "wifi device", status=1)],
        connection_infos={"D22222222": {"localIp": "0.0.0.0", "netIp": "5.5.5.5"}},
        status_infos={"D22222222": {"globalStatus": 1, "upgradeAvailable": 0}},
        wifi_infos={"D22222222": {"signal": 60, "address": "192.168.1.50"}},
    )
    with aioresponses() as mock:
        mock.get(URL, payload=payload)
        devices = [d async for d in api.get_devices()]
    assert devices[0]["local_ip"] == "192.168.1.50"


async def test_get_devices_update_available_true(api):
    """update_available is True when upgradeAvailable is 1."""
    payload = _base_response(
        devices=[_base_device("D33333333", "device needing update")],
        status_infos={"D33333333": {"globalStatus": 1, "upgradeAvailable": 1}},
    )
    with aioresponses() as mock:
        mock.get(URL, payload=payload)
        devices = [d async for d in api.get_devices()]
    assert devices[0]["update_available"] is True


async def test_get_devices_missing_info_dicts(api):
    """All new fields are None when connectionInfos/statusInfos/wifiInfos are absent."""
    payload = {
        "deviceInfos": [_base_device("D44444444", "bare device")],
        "page": {"hasNext": False},
        "meta": {"code": 200},
    }
    with aioresponses() as mock:
        mock.get(URL, payload=payload)
        devices = [d async for d in api.get_devices()]
    assert devices[0]["local_ip"] is None
    assert devices[0]["wan_ip"] is None
    assert devices[0]["is_online"] is None
    assert devices[0]["wifi_signal"] is None
    assert devices[0]["update_available"] is None


VERIFICATION_CODE = "ABCDEF"
# md5(md5("ABCDEF").hexdigest()).hexdigest(), upper-case like the cloud may return it
ENCRYPT_PWD = "AA37AD52A5A65DF39791A95818FB3298"


@pytest.mark.parametrize(
    "encrypt_pwd, mismatch",
    [(ENCRYPT_PWD, False), ("0" * 32, True), (None, False)],
)
async def test_verification_code_check(api, caplog, encrypt_pwd, mismatch):
    """The code is compared with the encryptPwd like the app does, mismatch warns once."""
    caplog.set_level(logging.DEBUG, logger="hikconnect.api")
    status = {"isEncrypt": 1, **({"encryptPwd": encrypt_pwd} if encrypt_pwd else {})}
    payload = _base_response(
        devices=[_base_device("D66666666", "encrypted device", status=1)],
        status_infos={"D66666666": status},
    )
    with aioresponses() as mock:
        mock.get(URL, payload=payload)
        devices = [d async for d in api.get_devices()]
    assert devices[0]["is_encrypted"] is True
    caplog.clear()

    for _ in range(2):
        api._check_verification_code(  # pylint: disable=protected-access
            "D66666666", VERIFICATION_CODE
        )

    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    matches = [r for r in caplog.records if "matches the device" in r.getMessage()]
    if encrypt_pwd is None:
        assert not caplog.records
        return
    assert [r.getMessage() for r in matches] == [
        f"Verification code matches the device: {not mismatch}"
    ] * 2
    assert [r.getMessage() for r in warnings] == (
        ["Verification code does not match the device '***666'"] if mismatch else []
    )
    assert VERIFICATION_CODE not in caplog.text
    assert encrypt_pwd not in caplog.text
    assert "D66666666" not in caplog.text


async def test_get_devices_pagination(api):
    """Devices spanning two pages are all returned."""
    url_page2 = "https://api.hik-connect.com/v3/userdevices/v1/devices/pagelist?groupId=-1&limit=50&offset=50&filter=TIME_PLAN,CONNECTION,SWITCH,STATUS,STATUS_EXT,WIFI,NODISTURB,P2P,KMS,HIDDNS"
    page1 = _base_response(devices=[_base_device("D55555555", "page1 device")])
    page1["page"] = {"hasNext": True}
    page2 = _base_response(devices=[_base_device("D66666666", "page2 device")])
    with aioresponses() as mock:
        mock.get(URL, payload=page1)
        mock.get(url_page2, payload=page2)
        devices = [d async for d in api.get_devices()]
    assert len(devices) == 2
    assert devices[0]["serial"] == "D55555555"
    assert devices[1]["serial"] == "D66666666"


@pytest.fixture
def get_cameras_response():
    return {
        "cameraInfos": [
            {
                "cameraId": "4203fd7c5f89ce96f8ff0adfdbe8b731",
                "cameraName": "foo",
                "channelNo": 1,
                "cameraCover": "https://ieu.ezvizlife.com/assets/imgs/public/homeDevice.jpeg",
                "deviceSerial": "D12345678",
                "isShow": 1,
                "videoLevel": 2,
                "videoQualityInfos": [
                    {"streamType": 2, "videoLevel": 0},
                    {"streamType": 1, "videoLevel": 2},
                ],
                "streamBizUrl": "biz=1",
                "vtmInfo": {
                    "domain": "vtmcdsfra.ezvizlife.com",
                    "externalIp": "148.148.148.148",
                    "internalIp": None,
                    "port": 8554,
                    "forceStreamType": 0,
                    "isBackup": 0,
                },
                "deviceChannelInfo": {
                    "channelDeviceSerial": "D12345678",
                    "channelNo": 1,
                    "privacyStatus": 0,
                    "powerStatus": 0,
                    "globalStatus": 0,
                    "signalStatus": 1,
                },
                "cameraShareInfo": None,
                "extPermission": None,
            },
            {
                "cameraId": "cd72bc923956952194468738123b7a5e",
                "cameraName": "bar",
                "channelNo": 2,
                "cameraCover": "https://ieu.ezvizlife.com/assets/imgs/public/homeDevice.jpeg",
                "deviceSerial": "D12345678",
                "isShow": 0,
                "videoLevel": 2,
                "videoQualityInfos": [
                    {"streamType": 2, "videoLevel": 0},
                    {"streamType": 1, "videoLevel": 2},
                ],
                "streamBizUrl": "biz=1",
                "vtmInfo": {
                    "domain": "vtmcdsfra.ezvizlife.com",
                    "externalIp": "148.148.148.148",
                    "internalIp": None,
                    "port": 8554,
                    "forceStreamType": 0,
                    "isBackup": 0,
                },
                "deviceChannelInfo": {
                    "channelDeviceSerial": "D12345678",
                    "channelNo": 2,
                    "privacyStatus": 0,
                    "powerStatus": 0,
                    "globalStatus": 0,
                    "signalStatus": 1,
                },
                "cameraShareInfo": None,
                "extPermission": None,
            },
            {
                "cameraId": "d2a2057d853438d9a5b4954baec136e3",
                "cameraName": "baz",
                "channelNo": 3,
                "cameraCover": "https://ieu.ezvizlife.com/assets/imgs/public/homeDevice.jpeg",
                "deviceSerial": "D12345678",
                "isShow": 1,
                "videoLevel": 2,
                "videoQualityInfos": [
                    {"streamType": 2, "videoLevel": 0},
                    {"streamType": 1, "videoLevel": 2},
                ],
                "streamBizUrl": "biz=1",
                "vtmInfo": {
                    "domain": "vtmcdsfra.ezvizlife.com",
                    "externalIp": "148.148.148.148",
                    "internalIp": None,
                    "port": 8554,
                    "forceStreamType": 0,
                    "isBackup": 0,
                },
                "deviceChannelInfo": {
                    "channelDeviceSerial": "D12345678",
                    "channelNo": 3,
                    "privacyStatus": 0,
                    "powerStatus": 0,
                    "globalStatus": 0,
                    "signalStatus": 0,
                },
                "cameraShareInfo": None,
                "extPermission": None,
            },
        ],
        "meta": {"code": 200, "message": "操作成功", "moreInfo": None},
    }


async def test_get_cameras(api, get_cameras_response):
    with aioresponses() as mock:
        mock.get(
            "https://api.hik-connect.com/v3/userdevices/v1/cameras/info?deviceSerial=D12345678",
            payload=get_cameras_response,
        )
        cameras = [camera async for camera in api.get_cameras("D12345678")]
        assert len(cameras) == 3
        assert cameras == [
            {
                "id": "4203fd7c5f89ce96f8ff0adfdbe8b731",
                "name": "foo",
                "channel_number": 1,
                "signal_status": 1,
                "is_shown": 1,
            },
            {
                "id": "cd72bc923956952194468738123b7a5e",
                "name": "bar",
                "channel_number": 2,
                "signal_status": 1,
                "is_shown": 0,
            },
            {
                "id": "d2a2057d853438d9a5b4954baec136e3",
                "name": "baz",
                "channel_number": 3,
                "signal_status": 0,
                "is_shown": 1,
            },
        ]


# ---------------------------------------------------------------------------
# get_call_status()
# ---------------------------------------------------------------------------


async def test_get_call_status_uses_dedicated_headerless_session(api):
    device_serial = "D12345678"
    session_id = "session-id"
    captured: dict[str, Any] = {}
    api.client.set_session_id(session_id)

    def _callback(_url, **kwargs):
        assert api.client.headers["sessionId"] == session_id
        assert api.client.headers["clientType"] == "55"
        captured["headers"] = kwargs.get("headers", {})
        captured["params"] = kwargs.get("params")

    with aioresponses() as mock:
        mock.get(
            f"https://api.hik-connect.com/v3/devconfig/v1/call/{device_serial}/status"
            "?clientType=55&featureCode=4f41243847da693a4f356c0486114bc6&lang=en-US&sessionId=session-id",
            payload={
                "meta": {"code": 200},
                "data": '{"callStatus": 1, "callerInfo": {}}',
            },
            callback=_callback,
        )
        result = await api.get_call_status(device_serial)

    assert result["status"] == "idle"
    assert captured["params"] == {
        "sessionId": session_id,
        "clientType": "55",
        "lang": "en-US",
        "featureCode": FEATURE_CODE,
    }
    assert "sessionId" not in captured["headers"]
    assert api.client.headers["sessionId"] == session_id
    assert api.client.headers["clientType"] == "55"


async def test_get_call_status_log_masks_serial(api, caplog):
    caplog.set_level(logging.DEBUG)
    api.client.set_session_id("session-id")
    with aioresponses() as mock:
        mock.get(
            re.compile(r".*/call/D12345678/status.*"),
            payload={
                "meta": {"code": 200},
                "data": '{"callStatus": 1, "callerInfo": {}}',
                "deviceSerial": "D12345678",
            },
        )
        await api.get_call_status("D12345678")

    assert "D12345678" not in caplog.text
    assert "'deviceSerial': '***678'" in caplog.text
    assert "device '***678'" in caplog.text


async def test_get_call_status_empty_data_means_idle(api):
    device_serial = "D12345678"
    api.client.set_session_id("session-id")

    with aioresponses() as mock:
        mock.get(
            f"https://api.hik-connect.com/v3/devconfig/v1/call/{device_serial}/status"
            "?clientType=55&featureCode=4f41243847da693a4f356c0486114bc6&lang=en-US&sessionId=session-id",
            payload={
                "data": "",
                "meta": {"code": 200, "message": "操作成功", "moreInfo": None},
            },
        )
        result = await api.get_call_status(device_serial)

    assert result == {"status": "idle", "info": {}}


async def test_get_call_status_before_login_raises_device_offline(api):
    with pytest.raises(DeviceOffline):
        await api.get_call_status("D12345678")


# ---------------------------------------------------------------------------
# unlock() tests
# Real response shapes captured from live API (apiieu.hik-connect.com). The
# outer "meta.code" reports 200 ("success") in both cases below - the only
# difference is the "rc" value nested inside the "data" string. This was
# observed while the device concurrently reported a connectivity problem via
# get_call_status() (meta.code 2009), which unlock() has no way to see.
# ---------------------------------------------------------------------------

_UNLOCK_DEVICE_SERIAL = "D12345678"
_UNLOCK_URL = (
    f"https://api.hik-connect.com/v3/devconfig/v1/call/{_UNLOCK_DEVICE_SERIAL}"
    "/1/remote/unlock?srcId=1&lockId=0&userType=0"
)


async def test_unlock_success(api):
    with aioresponses() as mock:
        mock.put(
            _UNLOCK_URL,
            payload={
                "data": '{\t"apiId":\t2,\t"rc":\t1}',
                "meta": {"code": 200, "message": "操作成功", "moreInfo": None},
            },
        )
        # must not raise
        await api.unlock(_UNLOCK_DEVICE_SERIAL, channel_number=1, lock_index=0)


async def test_unlock_rejected_by_device(api):
    """Device-level rejection (rc != 1) although the API envelope reports success."""
    with aioresponses() as mock:
        mock.put(
            _UNLOCK_URL,
            payload={
                "data": '{\t"apiId":\t2,\t"rc":\t14}',
                "meta": {"code": 200, "message": "操作成功", "moreInfo": None},
            },
        )
        with pytest.raises(UnlockError):
            await api.unlock(_UNLOCK_DEVICE_SERIAL, channel_number=1, lock_index=0)


async def test_unlock_malformed_data(api):
    """Non-JSON / non-object `data` is normalized to UnlockError, not a raw parse error."""
    with aioresponses() as mock:
        mock.put(
            _UNLOCK_URL,
            payload={
                "data": "not json",
                "meta": {"code": 200, "message": "操作成功", "moreInfo": None},
            },
        )
        with pytest.raises(UnlockError):
            await api.unlock(_UNLOCK_DEVICE_SERIAL, channel_number=1, lock_index=0)


async def test_unlock_non_object_data(api):
    """Valid JSON that isn't an object (e.g. a list) is also normalized to UnlockError."""
    with aioresponses() as mock:
        mock.put(
            _UNLOCK_URL,
            payload={
                "data": "[1, 2, 3]",
                "meta": {"code": 200, "message": "操作成功", "moreInfo": None},
            },
        )
        with pytest.raises(UnlockError):
            await api.unlock(_UNLOCK_DEVICE_SERIAL, channel_number=1, lock_index=0)


async def test_unlock_error_envelope(api):
    """API-level failure (non-200 meta.code) is also surfaced as UnlockError."""
    with aioresponses() as mock:
        mock.put(
            _UNLOCK_URL,
            payload={
                "meta": {"code": 2009, "message": "设备网络异常", "moreInfo": None}
            },
        )
        with pytest.raises(UnlockError):
            await api.unlock(_UNLOCK_DEVICE_SERIAL, channel_number=1, lock_index=0)


# ---------------------------------------------------------------------------
# Area (group) management tests
# Real response shapes captured from live API (apiieu.hik-connect.com).
# ---------------------------------------------------------------------------

BASE_URL = "https://api.hik-connect.com"
DEVICE_SERIAL = "D12345678"
GROUP_ID = 242456


@pytest.fixture
def list_areas_response():
    """Real-shaped GET /v3/devices/group/{serial}/list response."""
    return {
        "meta": {"code": 200, "message": "操作成功", "moreInfo": None},
        "list": [
            {
                "groupId": 110548,
                "groupDevSerial": DEVICE_SERIAL,
                "groupName": "aleie",
                "groupType": 2,
                "mode": 1,
                "createTime": 1737221666000,
                "modifyTime": 1737221666000,
            },
            {
                "groupId": GROUP_ID,
                "groupDevSerial": DEVICE_SERIAL,
                "groupName": "Casa",
                "groupType": 2,
                "mode": 0,
                "createTime": 1779641493000,
                "modifyTime": 1779641493000,
            },
        ],
    }


@pytest.fixture
def get_area_response():
    """Real-shaped GET /v3/devices/group/{serial}/{group_id} response."""
    return {
        "meta": {"code": 200, "message": "操作成功", "moreInfo": None},
        "list": [
            {
                "groupId": GROUP_ID,
                "groupDevSerial": DEVICE_SERIAL,
                "memberId": "14f432199e2d4705b7dd728bfa36fb46",
            },
            {
                "groupId": GROUP_ID,
                "groupDevSerial": DEVICE_SERIAL,
                "memberId": "e31335fd6edf44d88a495a58e35aee73",
            },
        ],
    }


@pytest.fixture
def ok_response():
    """Generic success response used for write/delete/arm operations."""
    return {"meta": {"code": 200, "message": "操作成功", "moreInfo": None}}


class TestAreas:
    # ------------------------------------------------------------------ #
    # get_areas                                                            #
    # ------------------------------------------------------------------ #

    async def test_get_areas_yields_correct_shapes(self, api, list_areas_response):
        with aioresponses() as mock:
            mock.get(
                f"{BASE_URL}/v3/devices/group/{DEVICE_SERIAL}/list",
                payload=list_areas_response,
            )
            areas = [area async for area in api.get_areas(DEVICE_SERIAL)]

        assert len(areas) == 2
        assert areas[0] == {
            "group_id": 110548,
            "device_serial": DEVICE_SERIAL,
            "group_name": "aleie",
            "group_type": 2,
            "mode": 1,
            "create_time": 1737221666000,
            "modify_time": 1737221666000,
        }
        assert areas[1]["group_name"] == "Casa"
        assert areas[1]["mode"] == 0

    async def test_get_areas_empty_list(self, api):
        payload = {"meta": {"code": 200}, "list": []}
        with aioresponses() as mock:
            mock.get(
                f"{BASE_URL}/v3/devices/group/{DEVICE_SERIAL}/list",
                payload=payload,
            )
            areas = [area async for area in api.get_areas(DEVICE_SERIAL)]
        assert areas == []

    # ------------------------------------------------------------------ #
    # get_area                                                             #
    # ------------------------------------------------------------------ #

    async def test_get_area_returns_member_list(self, api, get_area_response):
        with aioresponses() as mock:
            mock.get(
                f"{BASE_URL}/v3/devices/group/{DEVICE_SERIAL}/{GROUP_ID}",
                payload=get_area_response,
            )
            members = await api.get_area(DEVICE_SERIAL, GROUP_ID)

        assert len(members) == 2
        assert members[0] == {
            "group_id": GROUP_ID,
            "device_serial": DEVICE_SERIAL,
            "member_id": "14f432199e2d4705b7dd728bfa36fb46",
        }
        assert members[1]["member_id"] == "e31335fd6edf44d88a495a58e35aee73"

    async def test_get_area_empty_group(self, api):
        payload = {"meta": {"code": 200}, "list": []}
        with aioresponses() as mock:
            mock.get(
                f"{BASE_URL}/v3/devices/group/{DEVICE_SERIAL}/{GROUP_ID}",
                payload=payload,
            )
            members = await api.get_area(DEVICE_SERIAL, GROUP_ID)
        assert members == []

    # ------------------------------------------------------------------ #
    # create_area                                                          #
    # ------------------------------------------------------------------ #

    async def test_create_area_sends_correct_payload(self, api):
        resource_ids = ["aaa111", "bbb222"]
        captured = {}
        create_response = {
            "meta": {"code": 200, "message": "操作成功", "moreInfo": None},
            "groupInfo": {
                "groupId": 99999,
                "groupDevSerial": DEVICE_SERIAL,
                "groupName": "TestArea",
                "groupType": 2,
                "mode": None,
                "createTime": 1783933420000,
                "modifyTime": 1783933420000,
            },
        }

        def _callback(_url, **kwargs):
            captured["json"] = kwargs.get("json") or kwargs.get("data")

        with aioresponses() as mock:
            mock.post(
                f"{BASE_URL}/v3/devices/group/{DEVICE_SERIAL}",
                payload=create_response,
                callback=_callback,
            )
            result = await api.create_area(DEVICE_SERIAL, "TestArea", resource_ids)

        assert captured["json"] == {
            "groupName": "TestArea",
            "resourceIds": resource_ids,
        }
        # Verify normalized return shape
        assert result == {
            "group_id": 99999,
            "device_serial": DEVICE_SERIAL,
            "group_name": "TestArea",
            "group_type": 2,
            "mode": None,
            "create_time": 1783933420000,
            "modify_time": 1783933420000,
        }

    # ------------------------------------------------------------------ #
    # update_area                                                          #
    # ------------------------------------------------------------------ #

    async def test_update_area_deletes_and_recreates(self, api):
        """update_area must delete the old area then POST to create a new one."""
        destroy_captured: dict[str, Any] = {}
        create_captured: dict[str, Any] = {}
        create_response = {
            "meta": {"code": 200, "message": "操作成功", "moreInfo": None},
            "groupInfo": {
                "groupId": 99998,
                "groupDevSerial": DEVICE_SERIAL,
                "groupName": "UpdatedName",
                "groupType": 2,
                "mode": None,
                "createTime": 1783933420000,
                "modifyTime": 1783933420000,
            },
        }

        def _destroy_cb(_url, **kwargs):
            destroy_captured["called"] = True

        def _create_cb(_url, **kwargs):
            create_captured["json"] = kwargs.get("json") or kwargs.get("data")

        with aioresponses() as mock:
            mock.delete(
                f"{BASE_URL}/v3/devices/group/{DEVICE_SERIAL}/{GROUP_ID}",
                payload={"meta": {"code": 200}},
                callback=_destroy_cb,
            )
            mock.post(
                f"{BASE_URL}/v3/devices/group/{DEVICE_SERIAL}",
                payload=create_response,
                callback=_create_cb,
            )
            result = await api.update_area(
                DEVICE_SERIAL, GROUP_ID, "UpdatedName", ["ccc333"]
            )

        assert destroy_captured.get("called") is True
        assert create_captured["json"] == {
            "groupName": "UpdatedName",
            "resourceIds": ["ccc333"],
        }
        assert result["group_id"] == 99998

    # ------------------------------------------------------------------ #
    # delete_area                                                          #
    # ------------------------------------------------------------------ #

    async def test_delete_area_uses_delete_endpoint(self, api, ok_response):
        with aioresponses() as mock:
            mock.delete(
                f"{BASE_URL}/v3/devices/group/{DEVICE_SERIAL}/{GROUP_ID}",
                payload=ok_response,
            )
            # delete_area returns None on success
            result = await api.delete_area(DEVICE_SERIAL, GROUP_ID)

        assert result is None

    # ------------------------------------------------------------------ #
    # set_area_defence_mode                                                #
    # ------------------------------------------------------------------ #

    async def test_set_area_defence_mode_sends_correct_payload(self, api, ok_response):
        captured = {}

        def _callback(_url, **kwargs):
            captured["json"] = kwargs.get("json") or kwargs.get("data")

        with aioresponses() as mock:
            mock.post(
                f"{BASE_URL}/v3/devices/group/{DEVICE_SERIAL}/switchDefenceMode",
                payload=ok_response,
                callback=_callback,
            )
            await api.set_area_defence_mode(DEVICE_SERIAL, GROUP_ID, 1)

        assert captured["json"] == {"groupId": GROUP_ID, "mode": 1}

    # ------------------------------------------------------------------ #
    # Convenience wrappers                                                 #
    # ------------------------------------------------------------------ #

    async def test_arm_area_uses_mode_1_by_default(self, api, ok_response):
        captured: dict[str, Any] = {}

        def _callback(_url, **kwargs):
            captured["json"] = kwargs.get("json") or kwargs.get("data")

        with aioresponses() as mock:
            mock.post(
                f"{BASE_URL}/v3/devices/group/{DEVICE_SERIAL}/switchDefenceMode",
                payload=ok_response,
                callback=_callback,
            )
            await api.arm_area(DEVICE_SERIAL, GROUP_ID)

        assert captured["json"]["mode"] == 1

    async def test_arm_area_silent_uses_mode_2_by_default(self, api, ok_response):
        captured: dict[str, Any] = {}

        def _callback(_url, **kwargs):
            captured["json"] = kwargs.get("json") or kwargs.get("data")

        with aioresponses() as mock:
            mock.post(
                f"{BASE_URL}/v3/devices/group/{DEVICE_SERIAL}/switchDefenceMode",
                payload=ok_response,
                callback=_callback,
            )
            await api.arm_area_silent(DEVICE_SERIAL, GROUP_ID)

        assert captured["json"]["mode"] == 2

    async def test_disarm_area_uses_mode_0(self, api, ok_response):
        captured: dict[str, Any] = {}

        def _callback(_url, **kwargs):
            captured["json"] = kwargs.get("json") or kwargs.get("data")

        with aioresponses() as mock:
            mock.post(
                f"{BASE_URL}/v3/devices/group/{DEVICE_SERIAL}/switchDefenceMode",
                payload=ok_response,
                callback=_callback,
            )
            await api.disarm_area(DEVICE_SERIAL, GROUP_ID)

        assert captured["json"]["mode"] == 0


# ---------------------------------------------------------------------------
# edit_area_members tests
# ---------------------------------------------------------------------------

MEMBER_ID_1 = "aaaa1111bbbb2222cccc3333dddd4444"
MEMBER_ID_2 = "eeee5555ffff6666aaaa7777bbbb8888"
MEMBER_ID_3 = "cccc9999dddd0000eeee1111ffff2222"


@pytest.fixture
def _one_member_area_response():
    """GET /v3/devices/group/{serial}/{group_id} with a single member."""
    return {
        "meta": {"code": 200},
        "list": [
            {
                "groupId": GROUP_ID,
                "groupDevSerial": DEVICE_SERIAL,
                "memberId": MEMBER_ID_1,
            }
        ],
    }


@pytest.fixture
def _two_member_area_response():
    """GET /v3/devices/group/{serial}/{group_id} with two members."""
    return {
        "meta": {"code": 200},
        "list": [
            {
                "groupId": GROUP_ID,
                "groupDevSerial": DEVICE_SERIAL,
                "memberId": MEMBER_ID_1,
            },
            {
                "groupId": GROUP_ID,
                "groupDevSerial": DEVICE_SERIAL,
                "memberId": MEMBER_ID_2,
            },
        ],
    }


@pytest.fixture
def _list_areas_for_edit():
    """GET /v3/devices/group/{serial}/list used by edit_area_members name lookup."""
    return {
        "meta": {"code": 200},
        "list": [
            {
                "groupId": GROUP_ID,
                "groupDevSerial": DEVICE_SERIAL,
                "groupName": "MyArea",
                "groupType": 2,
                "mode": 0,
                "createTime": 1000,
                "modifyTime": 1000,
            }
        ],
    }


class TestEditAreaMembers:
    # Shared recreate response fixture value used across tests
    _RECREATE_RESPONSE = {
        "meta": {"code": 200, "message": "操作成功", "moreInfo": None},
        "groupInfo": {
            "groupId": 300000,
            "groupDevSerial": DEVICE_SERIAL,
            "groupName": "MyArea",
            "groupType": 2,
            "mode": None,
            "createTime": 1800000000000,
            "modifyTime": 1800000000000,
        },
    }

    def _mock_update(self, mock, ok_response, create_callback=None):
        """Register the DELETE → POST(create) mock pair used by update_area."""
        mock.delete(
            f"{BASE_URL}/v3/devices/group/{DEVICE_SERIAL}/{GROUP_ID}",
            payload=ok_response,
        )
        mock.post(
            f"{BASE_URL}/v3/devices/group/{DEVICE_SERIAL}",
            payload=self._RECREATE_RESPONSE,
            callback=create_callback,
        )

    # ------------------------------------------------------------------ #
    # add members                                                          #
    # ------------------------------------------------------------------ #

    async def test_add_member_updates_area(
        self, api, _one_member_area_response, _list_areas_for_edit, ok_response
    ):
        """Adding a camera ID appends it to existing members."""
        create_captured: dict[str, Any] = {}

        def _create_cb(_url, **kwargs):
            create_captured["json"] = kwargs.get("json") or kwargs.get("data")

        with aioresponses() as mock:
            mock.get(
                f"{BASE_URL}/v3/devices/group/{DEVICE_SERIAL}/{GROUP_ID}",
                payload=_one_member_area_response,
            )
            mock.get(
                f"{BASE_URL}/v3/devices/group/{DEVICE_SERIAL}/list",
                payload=_list_areas_for_edit,
            )
            self._mock_update(mock, ok_response, create_callback=_create_cb)
            result = await api.edit_area_members(
                DEVICE_SERIAL, GROUP_ID, add_ids=[MEMBER_ID_2]
            )

        assert result["action"] == "updated"
        assert result["group_id"] == 300000
        assert result["member_ids"] == [MEMBER_ID_1, MEMBER_ID_2]
        assert create_captured["json"]["resourceIds"] == [MEMBER_ID_1, MEMBER_ID_2]
        assert create_captured["json"]["groupName"] == "MyArea"

    async def test_add_duplicate_member_is_ignored(
        self, api, _one_member_area_response, _list_areas_for_edit, ok_response
    ):
        """Adding an ID already present must not create duplicates."""
        create_captured: dict[str, Any] = {}

        def _create_cb(_url, **kwargs):
            create_captured["json"] = kwargs.get("json") or kwargs.get("data")

        with aioresponses() as mock:
            mock.get(
                f"{BASE_URL}/v3/devices/group/{DEVICE_SERIAL}/{GROUP_ID}",
                payload=_one_member_area_response,
            )
            mock.get(
                f"{BASE_URL}/v3/devices/group/{DEVICE_SERIAL}/list",
                payload=_list_areas_for_edit,
            )
            self._mock_update(mock, ok_response, create_callback=_create_cb)
            result = await api.edit_area_members(
                DEVICE_SERIAL, GROUP_ID, add_ids=[MEMBER_ID_1]
            )

        assert result["action"] == "updated"
        assert result["member_ids"] == [MEMBER_ID_1]  # no duplicates
        assert create_captured["json"]["resourceIds"] == [MEMBER_ID_1]

    # ------------------------------------------------------------------ #
    # remove members                                                       #
    # ------------------------------------------------------------------ #

    async def test_remove_member_keeps_area_when_others_remain(
        self, api, _two_member_area_response, _list_areas_for_edit, ok_response
    ):
        """Removing one of two members recreates the area with one member."""
        create_captured: dict[str, Any] = {}

        def _create_cb(_url, **kwargs):
            create_captured["json"] = kwargs.get("json") or kwargs.get("data")

        with aioresponses() as mock:
            mock.get(
                f"{BASE_URL}/v3/devices/group/{DEVICE_SERIAL}/{GROUP_ID}",
                payload=_two_member_area_response,
            )
            mock.get(
                f"{BASE_URL}/v3/devices/group/{DEVICE_SERIAL}/list",
                payload=_list_areas_for_edit,
            )
            self._mock_update(mock, ok_response, create_callback=_create_cb)
            result = await api.edit_area_members(
                DEVICE_SERIAL, GROUP_ID, remove_ids=[MEMBER_ID_2]
            )

        assert result["action"] == "updated"
        assert result["member_ids"] == [MEMBER_ID_1]
        assert create_captured["json"]["resourceIds"] == [MEMBER_ID_1]

    async def test_remove_last_member_deletes_area(
        self, api, _one_member_area_response, _list_areas_for_edit, ok_response
    ):
        """Removing the last member must delete the area (not recreate it)."""
        with aioresponses() as mock:
            mock.get(
                f"{BASE_URL}/v3/devices/group/{DEVICE_SERIAL}/{GROUP_ID}",
                payload=_one_member_area_response,
            )
            mock.get(
                f"{BASE_URL}/v3/devices/group/{DEVICE_SERIAL}/list",
                payload=_list_areas_for_edit,
            )
            mock.delete(
                f"{BASE_URL}/v3/devices/group/{DEVICE_SERIAL}/{GROUP_ID}",
                payload=ok_response,
            )
            result = await api.edit_area_members(
                DEVICE_SERIAL, GROUP_ID, remove_ids=[MEMBER_ID_1]
            )

        assert result["action"] == "deleted"
        assert result["group_id"] == GROUP_ID

    # ------------------------------------------------------------------ #
    # add + remove simultaneously                                          #
    # ------------------------------------------------------------------ #

    async def test_add_and_remove_simultaneously(
        self, api, _two_member_area_response, _list_areas_for_edit, ok_response
    ):
        """Can add a new member and remove an existing one in a single call."""
        create_captured: dict[str, Any] = {}

        def _create_cb(_url, **kwargs):
            create_captured["json"] = kwargs.get("json") or kwargs.get("data")

        with aioresponses() as mock:
            mock.get(
                f"{BASE_URL}/v3/devices/group/{DEVICE_SERIAL}/{GROUP_ID}",
                payload=_two_member_area_response,
            )
            mock.get(
                f"{BASE_URL}/v3/devices/group/{DEVICE_SERIAL}/list",
                payload=_list_areas_for_edit,
            )
            self._mock_update(mock, ok_response, create_callback=_create_cb)
            result = await api.edit_area_members(
                DEVICE_SERIAL,
                GROUP_ID,
                add_ids=[MEMBER_ID_3],
                remove_ids=[MEMBER_ID_1],
            )

        assert result["action"] == "updated"
        # MEMBER_ID_1 removed, MEMBER_ID_2 kept, MEMBER_ID_3 appended
        assert result["member_ids"] == [MEMBER_ID_2, MEMBER_ID_3]

    # ------------------------------------------------------------------ #
    # group_name shortcut                                                  #
    # ------------------------------------------------------------------ #

    async def test_provided_group_name_skips_area_list_call(
        self, api, _one_member_area_response, ok_response
    ):
        """When group_name is passed explicitly, get_areas() must NOT be called."""
        with aioresponses() as mock:
            mock.get(
                f"{BASE_URL}/v3/devices/group/{DEVICE_SERIAL}/{GROUP_ID}",
                payload=_one_member_area_response,
            )
            # update_area = delete + recreate; no /list call should happen
            mock.delete(
                f"{BASE_URL}/v3/devices/group/{DEVICE_SERIAL}/{GROUP_ID}",
                payload=ok_response,
            )
            mock.post(
                f"{BASE_URL}/v3/devices/group/{DEVICE_SERIAL}",
                payload=self._RECREATE_RESPONSE,
            )
            result = await api.edit_area_members(
                DEVICE_SERIAL,
                GROUP_ID,
                add_ids=[MEMBER_ID_2],
                group_name="ExplicitName",
            )

        assert result["action"] == "updated"

    # ------------------------------------------------------------------ #
    # error cases                                                          #
    # ------------------------------------------------------------------ #

    async def test_raises_when_no_ids_provided(self, api):
        """ValueError if both add_ids and remove_ids are empty."""
        with pytest.raises(ValueError, match="add_ids.*remove_ids"):
            await api.edit_area_members(DEVICE_SERIAL, GROUP_ID)


# ---------------------------------------------------------------------------
# Snapshot
# ---------------------------------------------------------------------------

CAPTURE_URL = f"{BASE_URL}/v3/devices/security/capture?deviceSerial={DEVICE_SERIAL}&channelNo=1&isEncrypted={{}}"
PIC_URL = "https://storage.example.com/capture/abc.jpg?sign=xyz"
JPEG = b"\xff\xd8\xff\xe0" + b"jpeg-body" * 10


def _encrypt_image(image, verification_code):
    key = verification_code.encode().ljust(16, b"\0")
    iv = b"01234567".ljust(16, b"\0")
    padder = padding.PKCS7(128).padder()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    ciphertext = encryptor.update(padder.update(image) + padder.finalize())
    return b"hikencode".ljust(48, b"\0") + ciphertext + encryptor.finalize()


def _capture_response(pic_url=PIC_URL):
    return {"meta": {"code": 200}, "captureInfo": {"picUrl": pic_url}}


class TestSnapshot:
    async def test_plain(self, api):
        api.client.set_session_id("secret-session")
        captured: dict[str, Any] = {}
        with aioresponses() as mock:
            mock.put(CAPTURE_URL.format(0), payload=_capture_response())
            mock.get(
                PIC_URL,
                body=JPEG,
                callback=lambda url, **kwargs: captured.update(kwargs),
            )
            assert await api.get_snapshot(DEVICE_SERIAL, 1) == JPEG
        # session must not leak to the storage server, the other headers go as before
        assert "sessionId" not in captured["headers"]
        assert captured["headers"]["clientType"] == "55"
        assert api.client.headers["sessionId"] == "secret-session"

    async def test_encrypted(self, api):
        with aioresponses() as mock:
            mock.put(CAPTURE_URL.format(1), payload=_capture_response())
            mock.get(PIC_URL, body=_encrypt_image(JPEG, "ABCDEF"))
            image = await api.get_snapshot(
                DEVICE_SERIAL, 1, is_encrypted=True, verification_code="ABCDEF"
            )
        assert image == JPEG

    async def test_encrypted_without_code(self, api):
        with aioresponses() as mock:
            mock.put(CAPTURE_URL.format(1), payload=_capture_response())
            mock.get(PIC_URL, body=_encrypt_image(JPEG, "ABCDEF"))
            with pytest.raises(SnapshotError, match="verification code is required"):
                await api.get_snapshot(DEVICE_SERIAL, 1, is_encrypted=True)

    async def test_wrong_code(self):
        with pytest.raises(SnapshotError, match="wrong verification code"):
            HikConnect.decrypt_image(_encrypt_image(JPEG, "ABCDEF"), "XXXXXX")

    async def test_capture_failed(self, api):
        with aioresponses() as mock:
            mock.put(
                CAPTURE_URL.format(0),
                payload={"meta": {"code": 2003, "message": "device offline"}},
            )
            with pytest.raises(SnapshotError, match="Unexpected capture response"):
                await api.get_snapshot(DEVICE_SERIAL, 1)


async def _headers_of_request_sent_during(
    api, mock, operation, method, url, **response
):  # pylint: disable=too-many-arguments
    """Headers of an answer sent while `operation` waits for its `method` request to `url`."""
    pending, release = asyncio.Event(), asyncio.Event()
    captured: dict[str, Any] = {}

    async def _hold(_url, **_kwargs):
        pending.set()
        await release.wait()

    getattr(mock, method)(url, callback=_hold, **response)
    mock.put(
        f"{BASE_URL}/v3/devconfig/v1/call/{DEVICE_SERIAL}/operation?cmdId=2&handler=",
        payload={"data": '{"rc": 1}', "meta": {"code": 200}},
        callback=lambda _url, **kwargs: captured.update(kwargs),
    )
    task = asyncio.create_task(operation())
    await asyncio.wait_for(pending.wait(), 1)
    await api.answer_call(DEVICE_SERIAL)
    release.set()
    await task
    return captured["headers"]


async def test_request_during_snapshot_download_keeps_session(api):
    """Issue #93: the download of picUrl took the session from requests sent meanwhile."""
    api.client.set_session_id("secret-session")
    with aioresponses() as mock:
        mock.put(CAPTURE_URL.format(0), payload=_capture_response())
        headers = await _headers_of_request_sent_during(
            api,
            mock,
            lambda: api.get_snapshot(DEVICE_SERIAL, 1),
            "get",
            PIC_URL,
            body=JPEG,
        )
    assert headers["sessionId"] == "secret-session"


async def test_request_during_refresh_login_keeps_session(api, refresh_login_response):
    """Issue #93: the session refresh took the session from requests sent meanwhile."""
    api.client.set_session_id("secret-session")
    api._refresh_session_id = "refresh-id"  # pylint: disable=protected-access
    with aioresponses() as mock:
        headers = await _headers_of_request_sent_during(
            api,
            mock,
            api.refresh_login,
            "put",
            f"{BASE_URL}/v3/apigateway/login",
            payload=refresh_login_response,
        )
    assert headers["sessionId"] == "secret-session"


async def test_answer_call_sends_username_as_handler(api, valid_login_response):
    """The app identifies who answers by the account username, not the login (e-mail)."""
    with aioresponses() as mock:
        mock_login_v6(mock, valid_login_response)
        await api.login("foobar@example.com", "password")
        url = f"{api.BASE_URL}/v3/devconfig/v1/call/D12345678/operation?cmdId=2&handler=foobar"
        mock.put(
            url, payload={"data": '{\t"apiId":\t3,\t"rc":\t1}', "meta": {"code": 200}}
        )
        await api.answer_call("D12345678")
        assert any(str(u) == url for (_, u) in mock.requests)  # type: ignore[union-attr]


@pytest.mark.parametrize("data", ['{"apiId": 3, "rc": 14}', ""])
async def test_call_operation_rejected(api, data):
    """The app requires "rc" 1, issue #59 had empty data and the call kept ringing."""
    url = f"{api.BASE_URL}/v3/devconfig/v1/call/D12345678/operation?cmdId=5&handler="
    with aioresponses() as mock:
        mock.put(url, payload={"data": data, "meta": {"code": 200}})
        with pytest.raises(CallError):
            await api.hangup_call("D12345678")


ISAPI_V2_URL = f"{BASE_URL}/api/device/isapi"
ISAPI_V3_URL = f"{BASE_URL}/v3/userdevices/v1/isapi"
ISAPI_OK = '{"statusCode": 1, "statusString": "OK", "subStatusCode": "ok"}'
ISAPI_OK_XML = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    '<ResponseStatus version="2.0" xmlns="http://www.isapi.org/ver20/XMLSchema">\n'
    "<requestURL>/ISAPI</requestURL>\n<statusCode>1</statusCode>\n</ResponseStatus>"
)


def _sent_form(mock):
    ((call,),) = mock.requests.values()
    return call.kwargs["data"]


class TestIntercom:  # pylint: disable=too-many-public-methods
    """Formats come from the app and ISAPI docs, none of them was captured from a device."""

    @pytest.mark.parametrize(
        "support_ext, relays", [('{"501":"2"}', 2), ("{}", 0), (None, 0)]
    )
    async def test_relay_count(self, api, get_devices_response, support_ext, relays):
        get_devices_response["deviceInfos"][0]["supportExt"] = support_ext
        with aioresponses() as mock:
            mock.get(URL, payload=get_devices_response)
            devices = [device async for device in api.get_devices()]
        assert devices[0]["relays"] == relays
        assert devices[0]["is_intercom"] is True

    @pytest.mark.parametrize(
        "support_ext, isapi",
        [('{"145":"1"}', True), ('{"145":"0"}', False), (None, False)],
    )
    async def test_isapi_support(self, api, get_devices_response, support_ext, isapi):
        get_devices_response["deviceInfos"][0]["supportExt"] = support_ext
        with aioresponses() as mock:
            mock.get(URL, payload=get_devices_response)
            devices = [device async for device in api.get_devices()]
        assert devices[0]["isapi"] is isapi

    @pytest.mark.parametrize(
        "status, expected",
        [
            ("idle", "idle"),
            ("ring", "ringing"),
            ("onCall", "call in progress"),
            ("", "unknown"),
        ],
    )
    async def test_get_call_status_isapi(self, api, status, expected):
        data = {"CallerInfo": {"status": status, "lockNum": 2, "callId": "x"}}
        with aioresponses() as mock:
            mock.post(
                ISAPI_V3_URL, payload={"meta": {"code": 200}, "data": json.dumps(data)}
            )
            res = await api.get_call_status(DEVICE_SERIAL, isapi=True, channel_number=1)
            form = _sent_form(mock)
        assert res == {"status": expected, "info": {"lock_number": 2}}
        assert form == {
            "deviceSerial": DEVICE_SERIAL,
            "channelNo": "1",
            "apiKey": "100112",
            "apiData": "GET /ISAPI/VideoIntercom/callerInfo?format=json\r\n",
        }

    @pytest.mark.parametrize(
        "payload", [{"meta": {"code": 2009}}, {"meta": {"code": 200}, "data": "{}"}]
    )
    async def test_get_call_status_isapi_failure(self, api, payload):
        with aioresponses() as mock:
            mock.post(ISAPI_V3_URL, payload=payload)
            with pytest.raises(IsapiError):
                await api.get_call_status(DEVICE_SERIAL, isapi=True)

    async def test_get_call_status_isapi_no_call(self, api):
        # the response of a DS-KD8003 while idle, issue #86
        rejected = {
            "statusCode": 4,
            "statusString": "Invalid Operation",
            "subStatusCode": "invalidOperation",
            "errorMsg": "invalidOperation",
            "errorCode": 1073741830,
        }
        with aioresponses() as mock:
            mock.post(
                ISAPI_V3_URL,
                payload={"meta": {"code": 200}, "data": json.dumps(rejected)},
            )
            res = await api.get_call_status(DEVICE_SERIAL, isapi=True)
        assert res == {"status": "idle", "info": {}}

    async def test_get_call_status_ver_flag(self, api):
        api.client.set_session_id("session-id")
        data = {"verFlag": 1, "callStatus": 1, "callerInfo": {"status": "ring"}}
        with aioresponses() as mock:
            mock.get(
                f"{BASE_URL}/v3/devconfig/v1/call/{DEVICE_SERIAL}/status"
                "?clientType=55&featureCode=4f41243847da693a4f356c0486114bc6&lang=en-US&sessionId=session-id",
                payload={"meta": {"code": 200}, "data": json.dumps(data)},
            )
            res = await api.get_call_status(DEVICE_SERIAL)
        assert res == {"status": "ringing", "info": {}}

    async def test_get_call_status_ver_flag_without_status(self, api):
        api.client.set_session_id("session-id")
        data = {"verFlag": 1, "callStatus": 2, "callerInfo": {"buildingNo": 1}}
        with aioresponses() as mock:
            mock.get(
                f"{BASE_URL}/v3/devconfig/v1/call/{DEVICE_SERIAL}/status"
                "?clientType=55&featureCode=4f41243847da693a4f356c0486114bc6&lang=en-US&sessionId=session-id",
                payload={"meta": {"code": 200}, "data": json.dumps(data)},
            )
            res = await api.get_call_status(DEVICE_SERIAL)
        assert res == {"status": "ringing", "info": {"building_number": 1}}

    async def test_unlock_isapi(self, api):
        with aioresponses() as mock:
            mock.post(
                ISAPI_V3_URL, payload={"meta": {"code": 200}, "data": ISAPI_OK_XML}
            )
            await api.unlock(DEVICE_SERIAL, 1, lock_index=1, isapi=True)
            form = _sent_form(mock)
        assert form == {
            "deviceSerial": DEVICE_SERIAL,
            "channelNo": "1",
            "apiKey": "100044",
            "apiData": "PUT /ISAPI/AccessControl/RemoteControl/door/2\r\n"
            " <RemoteControlDoor><channelNo>1</channelNo><cmd>open</cmd>"
            "<controlType>monitor</controlType></RemoteControlDoor>",
        }

    @pytest.mark.parametrize(
        "payload",
        [
            {"meta": {"code": 2009}},
            {"meta": {"code": 200}, "data": '{"statusCode": 4}'},
        ],
    )
    async def test_unlock_isapi_failure(self, api, payload):
        with aioresponses() as mock:
            mock.post(ISAPI_V3_URL, payload=payload)
            with pytest.raises(UnlockError):
                await api.unlock(DEVICE_SERIAL, 1, isapi=True)

    @pytest.mark.parametrize(
        "method, cmd_type",
        [
            ("answer_call", "answer"),
            ("cancel_call", "reject"),
            ("hangup_call", "hangUp"),
        ],
    )
    async def test_call_operation_isapi(self, api, method, cmd_type):
        api._username = "foobar"  # pylint: disable=protected-access
        with aioresponses() as mock:
            mock.post(ISAPI_V3_URL, payload={"meta": {"code": 200}, "data": ISAPI_OK})
            await getattr(api, method)(DEVICE_SERIAL, isapi=True, channel_number=1)
            form = _sent_form(mock)
        assert form == {
            "deviceSerial": DEVICE_SERIAL,
            "channelNo": "1",
            "apiKey": "100113",
            "apiData": "PUT /ISAPI/VideoIntercom/callSignal?format=json\r\n"
            '{"CallSignal":{"channelID":0,"cmdType":"%s","sessionId":"foobar"}}'
            % cmd_type,
        }

    async def test_call_operation_isapi_failure(self, api):
        with aioresponses() as mock:
            mock.post(
                ISAPI_V3_URL,
                payload={"meta": {"code": 200}, "data": '{"statusCode": 4}'},
            )
            with pytest.raises(CallError):
                await api.hangup_call(DEVICE_SERIAL, isapi=True)

    async def test_call_operation_isapi_no_call(self, api):
        """Answer pressed without a call (#86, DS-KD8003)."""
        data = {
            "statusCode": 4,
            "statusString": "Invalid Operation",
            "subStatusCode": "noRequest",
            "errorMsg": "noRequest",
            "errorCode": 1073770506,
        }
        with aioresponses() as mock:
            mock.post(
                ISAPI_V3_URL, payload={"meta": {"code": 200}, "data": json.dumps(data)}
            )
            with pytest.raises(CallError, match="^no call in progress$"):
                await api.answer_call(DEVICE_SERIAL, isapi=True)

    async def test_get_relays(self, api):
        outputs = [
            {"id": 7, "name": "Gate", "status": "off", "duration": 5},
            {"status": "on", "duration": 5, "durationConstOutputEnable": True},
            {"name": "Garage", "status": "offline"},
        ]
        data = {"OutputSearch": {"OutputList": [{"Output": o} for o in outputs]}}
        with aioresponses() as mock:
            mock.post(
                ISAPI_V3_URL,
                payload={"meta": {"code": 200}, "data": json.dumps(data)},
            )
            relays = await api.get_relays(DEVICE_SERIAL, 3)
            form = _sent_form(mock)
        assert relays == [
            {"id": 0, "name": "Gate", "is_on": False, "duration": 5},
            {"id": 1, "name": "", "is_on": True, "duration": 0},
            {"id": 2, "name": "Garage", "is_on": None, "duration": 0},
        ]
        assert form["deviceSerial"] == DEVICE_SERIAL
        request, body = form["apiData"].split("\r\n")
        assert request == "POST /ISAPI/SecurityCP/status/outputStatus?format=json"
        assert json.loads(body)["OutputCond"]["maxResults"] == 3

    @pytest.mark.parametrize("is_on, switch", [(True, "open"), (False, "close")])
    async def test_set_relay(self, api, is_on, switch):
        with aioresponses() as mock:
            mock.post(ISAPI_V3_URL, payload={"meta": {"code": 200}, "data": ISAPI_OK})
            await api.set_relay(DEVICE_SERIAL, 1, is_on)
            assert _sent_form(mock) == {
                "deviceSerial": DEVICE_SERIAL,
                "apiKey": "100014",
                "apiData": "PUT /ISAPI/SecurityCP/control/outputs/1?format=json\r\n"
                '{"OutputsCtrl": {"switch": "%s"}}' % switch,
            }

    @pytest.mark.parametrize(
        "payload",
        [
            {"meta": {"code": 2009}},
            {"meta": {"code": 200}},
            {"meta": {"code": 200}, "data": ""},
            {"meta": {"code": 200}, "data": "[]"},
            {"meta": {"code": 200}, "data": "{}"},
            {"meta": {"code": 200}, "data": '{"statusCode": 4}'},
        ],
    )
    async def test_set_relay_failure(self, api, payload):
        with aioresponses() as mock:
            mock.post(ISAPI_V3_URL, payload=payload)
            with pytest.raises(IsapiError):
                await api.set_relay(DEVICE_SERIAL, 0, True)

    async def test_malformed_cloud_response(self, api):
        with aioresponses() as mock:
            mock.post(ISAPI_V2_URL, body="<html>")
            with pytest.raises(IsapiError):
                await api.get_scene(DEVICE_SERIAL)

    async def test_capabilities(self, api):
        data = (
            '<VideoIntercomCap xmlns="http://www.isapi.org/ver20/XMLSchema">'
            "<isSupportAlarmControlByPhone>true</isSupportAlarmControlByPhone>"
            "<isSupportSceneManage>false</isSupportSceneManage></VideoIntercomCap>"
        )
        with aioresponses() as mock:
            mock.post(ISAPI_V2_URL, payload={"resultCode": "0", "data": data})
            res = await api.get_intercom_capabilities(DEVICE_SERIAL)
        assert res == {"alarm": True, "scenes": False}

    @pytest.mark.parametrize(
        "command, expected", [("setupAlarm", True), ("closeAlarm", False)]
    )
    async def test_alarm(self, api, command, expected):
        cfg = (
            f"<AlarmControlByPhoneCfg><commandType>{command}</commandType>"
            "</AlarmControlByPhoneCfg>"
        )
        with aioresponses() as mock:
            mock.post(ISAPI_V2_URL, payload={"resultCode": 0, "data": cfg})
            assert await api.is_alarm_armed(DEVICE_SERIAL) is expected
        with aioresponses() as mock:
            mock.post(ISAPI_V2_URL, payload={"resultCode": 0, "data": ISAPI_OK_XML})
            await api.set_alarm_armed(DEVICE_SERIAL, expected)
            assert _sent_form(mock) == {
                "subSerial": DEVICE_SERIAL,
                "cmdId": "19713",
                "transmissionData": "PUT /ISAPI/SecurityCP/AlarmControlByPhone\r\n "
                + cfg,
            }

    async def test_unknown_alarm_state(self, api):
        data = "<AlarmControlByPhoneCfg></AlarmControlByPhoneCfg>"
        with aioresponses() as mock:
            mock.post(ISAPI_V2_URL, payload={"resultCode": 0, "data": data})
            with pytest.raises(IsapiError):
                await api.is_alarm_armed(DEVICE_SERIAL)

    @pytest.mark.parametrize(
        "error, message",
        [
            ("<errorMsg>noSetAlarmPassword</errorMsg>", "password"),
            ("<errorCode>1073770505</errorCode>", "password"),
            ("<errorCode>1073784445</errorCode>", "enable the alarm"),
            ("<errorCode>1</errorCode>", "rejected"),
        ],
    )
    async def test_alarm_errors(self, api, error, message):
        data = f"<ResponseStatus><statusCode>4</statusCode>{error}</ResponseStatus>"
        with aioresponses() as mock:
            mock.post(ISAPI_V2_URL, payload={"resultCode": 0, "data": data})
            with pytest.raises(IsapiError, match=message):
                await api.set_alarm_armed(DEVICE_SERIAL, True)

    async def test_scene(self, api):
        data = '{"SceneNowMode": {"sceneId": 3}}'
        with aioresponses() as mock:
            mock.post(ISAPI_V2_URL, payload={"resultCode": 0, "data": data})
            assert await api.get_scene(DEVICE_SERIAL) == 3
        with aioresponses() as mock:
            mock.post(ISAPI_V2_URL, payload={"resultCode": 0, "data": ISAPI_OK})
            await api.set_scene(DEVICE_SERIAL, 3)
            assert _sent_form(mock)["transmissionData"] == (
                f"PUT /ISAPI/VideoIntercom/scene/nowMode?format=json\r\n{data}"
            )

    @pytest.mark.parametrize(
        "data, expected",
        [('{"nowMode": "atHome"}', 1), ('{"nowMode": "goToBed"}', 3)],
    )
    async def test_scene_name(self, api, data, expected):
        with aioresponses() as mock:
            mock.post(ISAPI_V2_URL, payload={"resultCode": 0, "data": data})
            assert await api.get_scene(DEVICE_SERIAL) == expected

    async def test_unknown_scene_name(self, api):
        with aioresponses() as mock:
            mock.post(
                ISAPI_V2_URL, payload={"resultCode": 0, "data": '{"nowMode": "x"}'}
            )
            with pytest.raises(IsapiError):
                await api.get_scene(DEVICE_SERIAL)


async def test_push_credentials(api, valid_login_response):
    base = "https://apiieu.hik-connect.com"
    with aioresponses() as mock:
        mock_login_v6(mock, valid_login_response)
        mock.put(f"{base}/v3/push/token", payload={"meta": {"code": 200}})
        mock.get(
            f"{base}/v3/configurations/system/info",
            payload={
                "meta": {"code": 200},
                "systemConfigInfo": {"pushDasDomain": "lbs.x", "pushDasPort": 8666},
            },
        )
        await api.login("username", "password")
        credentials = await api.push(lambda m: None).credentials()
        request = (mock.requests or {})[("PUT", yarl.URL(f"{base}/v3/push/token"))][0]
    assert request.kwargs["data"] == {"pushRegisterJson": '[{"channel":99}]'}
    session_id = valid_login_response["loginSession"]["sessionId"]
    assert credentials == (
        "lbs.x",
        8666,
        f"MOBILE:HikConnect2022:foobar:{FEATURE_CODE}",
        session_id,
    )


async def test_push_credentials_refresh_after_failed_registration(
    api, valid_login_response, refresh_login_response, monkeypatch
):
    """A failed registration refreshes the session, at most once per PUSH_REFRESH_INTERVAL."""
    base = "https://apiieu.hik-connect.com"
    system_info = {
        "meta": {"code": 200},
        "systemConfigInfo": {"pushDasDomain": "lbs.x", "pushDasPort": 8666},
    }
    now = [1000.0]
    monkeypatch.setattr("hikconnect.api.time.monotonic", lambda: now[0])
    with aioresponses() as mock:
        mock_login_v6(mock, valid_login_response)
        mock.put(
            f"{base}/v3/apigateway/login", payload=refresh_login_response, repeat=True
        )
        mock.put(f"{base}/v3/push/token", payload={"meta": {"code": 404}}, repeat=True)
        mock.get(
            f"{base}/v3/configurations/system/info", payload=system_info, repeat=True
        )
        await api.login("username", "password")
        push = api.push(lambda m: None)
        await push.credentials()
        await push.credentials()
        now[0] += PUSH_REFRESH_INTERVAL
        await push.credentials()
        requests = mock.requests or {}
        refreshes = requests[("PUT", yarl.URL(f"{base}/v3/apigateway/login"))]
        registrations = requests[("PUT", yarl.URL(f"{base}/v3/push/token"))]
    assert len(refreshes) == 2
    assert len(registrations) == 5


async def test_push_credentials_refresh_after_login_v2(
    api, valid_login_response, refresh_login_response
):
    """Login v2 does not register the push, the session refresh does like in the app."""
    base = "https://apiieu.hik-connect.com"
    with aioresponses() as mock:
        mock.get("https://api.hik-connect.com/v3/users/publickey", status=404)
        mock.post(
            "https://api.hik-connect.com/v3/users/login/v2",
            payload=valid_login_response,
        )
        mock.put(f"{base}/v3/apigateway/login", payload=refresh_login_response)
        system_info = {
            "meta": {"code": 200},
            "systemConfigInfo": {"pushDasDomain": "lbs.x", "pushDasPort": 8666},
        }
        for _ in range(2):
            mock.put(f"{base}/v3/push/token", payload={"meta": {"code": 404}})
            mock.get(f"{base}/v3/configurations/system/info", payload=system_info)
        await api.login("username", "password")
        push = api.push(lambda m: None)
        await push.credentials()
        await push.credentials()
        refreshes = (mock.requests or {})[
            ("PUT", yarl.URL(f"{base}/v3/apigateway/login"))
        ]
    assert len(refreshes) == 1
    assert refreshes[0].kwargs["data"]["pushRegisterJson"] == '[{"channel":99}]'
