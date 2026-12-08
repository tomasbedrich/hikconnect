from unittest.mock import MagicMock

import aiohttp
from multidict import CIMultiDict

from hikconnect import redact


def test_redact():
    message = {
        "ext": "1,https://x.com/a?token=s,2",
        "pics": ["http://y/b"],
        "n": 1,
        "loginSession": {"sessionId": "s", "rfSessionId": "r"},
        "loginUser": {"userId": "u", "email": "e@x.com", "phone": None, "username": ""},
    }
    assert redact.redact(message) == {
        "ext": "1,<url>,2",
        "pics": ["<url>"],
        "n": 1,
        "loginSession": {"sessionId": "***", "rfSessionId": "***"},
        "loginUser": {"userId": "***", "email": "***", "phone": None, "username": ""},
    }


def test_redact_device_secrets_and_public_ips():
    devices = {
        "loginTerminalStatus": {"signId": "0123456789abcdef"},
        "loginUser": {"customno": "c", "location": "l"},
        "statusInfos": {"x": {"encryptPwd": "p", "optionals": {"authCode": "a"}}},
        "connectionInfos": {"x": {"localIp": "192.168.0.2", "netIp": "8.8.4.4"}},
        "wifiInfos": {"x": {"address": "8.8.8.8", "mask": "255.255.255.0"}},
        "stun1Addr": "8.8.4.4",
        "vtmAddr": "8.8.4.4:554",
        "version": "V5.7.15 build 230515",
    }
    assert redact.redact(devices) == {
        "loginTerminalStatus": {"signId": "***def"},
        "loginUser": {"customno": "***", "location": "***"},
        "statusInfos": {"x": {"encryptPwd": "***", "optionals": {"authCode": "***"}}},
        "connectionInfos": {"x": {"localIp": "192.168.0.2", "netIp": "***.4"}},
        "wifiInfos": {"x": {"address": "***.8", "mask": "255.255.255.0"}},
        "stun1Addr": "***.4",
        "vtmAddr": "***.4:554",
        "version": "V5.7.15 build 230515",
    }
    assert redact.redact('{"sessionId":"0123456789"}') == '{"sessionId":"***789"}'
    assert redact.redact("<ip>8.8.8.8</ip>") == "<ip>***.8</ip>"


def test_mask_serial():
    assert redact.mask_serial("D12345678") == "***678"
    assert redact.mask_serial("ab") == "***"
    ext = (
        "14,2026-12-05 14:48:04,D12345678,0,4,2026-D12345678-1,eyJoYW5kbGVyIjoiYm9iIn0="
    )
    assert redact.redact({"serial": "D12345678", "ext": ext}) == {
        "serial": "***678",
        "ext": '14,2026-12-05 14:48:04,***678,0,4,2026-***678-1,{"handler": "***"}',
    }
    assert (
        redact.mask_serials('{"deviceSerial":"D12345678"}')
        == '{"deviceSerial":"***678"}'
    )
    devices = {
        "deviceInfos": [{"deviceSerial": "D12345678", "deviceDomain": "D12345678"}],
        "connectionInfos": {"D12345678": {"localIp": "192.168.0.2"}},
        "cameraInfos": [
            {
                "cameraName": "D12345678",
                "deviceChannelInfo": {"channelDeviceSerial": "D12345678"},
            }
        ],
    }
    assert "D12345678" not in str(redact.redact(devices))
    assert (
        redact.redact('{"CallSignal":{"cmdType":"hangUp","sessionId":"bob"}}')
        == '{"CallSignal":{"cmdType":"hangUp","sessionId":"***"}}'
    )
    # a JSON escaped in the JSON of the cloud
    assert (
        redact.redact(
            '{"data":"{\\"deviceSerial\\": \\"D12345678\\", \\"sessionId\\":\\"bob\\"}"}'
        )
        == '{"data":"{\\"deviceSerial\\": \\"***678\\", \\"sessionId\\":\\"***\\"}"}'
    )
    assert redact.redact("<isSupportSerial>true</isSupportSerial>") == (
        "<isSupportSerial>true</isSupportSerial>"
    )


def test_redact_error():
    error = aiohttp.ClientResponseError(
        MagicMock(real_url="https://api.hik-connect.com/v3/x?deviceSerial=D12345678"),
        (),
        status=500,
        message="oops",
        headers=CIMultiDict(sessionId="secret-session"),
    )
    text = redact.redact_error(error)
    assert "500" in text and "oops" in text
    assert "D12345678" not in text and "secret-session" not in text
    assert redact.redact_error(TimeoutError()) == "TimeoutError"
