# pylint: disable=protected-access
import asyncio
import json
import logging
import socket
import struct
from unittest.mock import MagicMock

import aiohttp
import pytest

from hikconnect import push

SERIAL = "MOBILE:HikConnect2022:user:deadbeef"
SESSION_ID = "session"
DEVICE_ID = bytes(range(32))
SESSION_KEY = bytes(range(16, 32))


def test_native_vectors():
    """Synthetic vectors of libezLongLink 2.4.0 published by pyEzvizApi (Apache-2.0)."""
    shared = push.share_key(
        b"0123456789abcdef0123456789abcdef",
        b"MOBILE:ys7:synthetic-user:synthetic-phone",
    )
    assert shared == b"3DD7AAECD3B4BADF1061F42002EE6AC8"
    assert push.master_key(bytes.fromhex("11223344"), shared) == b"B130C5D0C2CD374E"


def test_redact():
    message = {
        "ext": "1,https://x.com/a?token=s,2",
        "pics": ["http://y/b"],
        "n": 1,
        "loginSession": {"sessionId": "s", "rfSessionId": "r"},
        "loginUser": {"userId": "u", "email": "e@x.com", "phone": None, "username": ""},
    }
    assert push.redact(message) == {
        "ext": "1,<url>,2",
        "pics": ["<url>"],
        "n": 1,
        "loginSession": {"sessionId": "***", "rfSessionId": "***"},
        "loginUser": {"userId": "***", "email": "***", "phone": None, "username": ""},
    }


def test_mask_serial():
    assert push.mask_serial("D12345678") == "***678"
    assert push.mask_serial("ab") == "***"
    ext = (
        "14,2026-12-05 14:48:04,D12345678,0,4,2026-D12345678-1,eyJoYW5kbGVyIjoiYm9iIn0="
    )
    assert push.redact({"serial": "D12345678", "ext": ext}) == {
        "serial": "***678",
        "ext": '14,2026-12-05 14:48:04,***678,0,4,2026-***678-1,{"handler": "***"}',
    }
    assert (
        push.mask_serials('{"deviceSerial":"D12345678"}') == '{"deviceSerial":"***678"}'
    )
    devices = {
        "deviceInfos": [{"deviceSerial": "D12345678", "deviceDomain": "D12345678"}],
        "connectionInfos": {"D12345678": {"localIp": "192.168.0.2"}},
        "cameraInfos": [
            {"cameraName": "D12345678", "deviceChannelInfo": {"channelDeviceSerial": "D12345678"}}
        ],
    }
    assert "D12345678" not in str(push.redact(devices))
    assert push.redact(
        '{"CallSignal":{"cmdType":"hangUp","sessionId":"bob"}}'
    ) == '{"CallSignal":{"cmdType":"hangUp","sessionId":"***"}}'
    # a JSON escaped in the JSON of the cloud
    assert push.redact(
        '{"data":"{\\"deviceSerial\\": \\"D12345678\\", \\"sessionId\\":\\"bob\\"}"}'
    ) == '{"data":"{\\"deviceSerial\\": \\"***678\\", \\"sessionId\\":\\"***\\"}"}'
    assert push.redact("<isSupportSerial>true</isSupportSerial>") == (
        "<isSupportSerial>true</isSupportSerial>"
    )


def test_redact_error():
    error = aiohttp.ClientResponseError(
        MagicMock(real_url="https://api.hik-connect.com/v3/x?deviceSerial=D12345678"),
        (),
        status=500,
        message="oops",
        headers={"sessionId": "secret-session"},
    )
    text = push.redact_error(error)
    assert "500" in text and "oops" in text
    assert "D12345678" not in text and "secret-session" not in text
    assert push.redact_error(TimeoutError()) == "TimeoutError"


async def test_log_hides_user_id(caplog):
    with socket.socket() as closed:
        closed.bind(("127.0.0.1", 0))
        port = closed.getsockname()[1]

    async def credentials():
        return "127.0.0.1", port, "MOBILE:HikConnect2022:secret-user:code", SESSION_ID

    caplog.set_level(logging.DEBUG)
    with pytest.raises(OSError):
        await push.Push(credentials, lambda m: None)._connect_once()
    assert "MOBILE:HikConnect2022:***:code" in caplog.text
    assert "secret-user" not in caplog.text


def frame(command, payload):
    return bytes([command]) + push._varint(len(payload)) + payload


def envelope(domain, command, seq, body):
    meta = json.dumps({"CmdVer": "v1", "Seq": seq, "MsgType": 1}).encode()
    plain = struct.pack(">H", len(meta)) + meta + body
    return frame(
        0x32,
        push._lenstring(f"/{SERIAL}/{domain}/{command}".encode())
        + b"\0\7"
        + push.encrypt(SESSION_KEY, plain),
    )


class FakeServer:  # pylint: disable=too-many-instance-attributes
    """The LBS server and the broker of the cloud, both on one port."""

    def __init__(self, reject=None, after_subscribe=None, connacks=()):
        self.reject = reject
        self.after_subscribe = after_subscribe or [
            envelope(1000, 1, 1, b'{"KeepAlive":{"Interval":60}}'),
            envelope(9000, 1, 2, b'{"alarmType":"x","pic":"https://p"}\0'),
        ]
        self.connacks = list(connacks)
        self.requests = []
        self.connects: list[bytes] = []
        self.pings = 0
        self.master = b"B130C5D0C2CD374E"
        self.connect = b""
        self.server: asyncio.Server | None = None
        self.port = 0
        self.puback = asyncio.Event()

    async def start(self):
        self.server = await asyncio.start_server(self.handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]

    async def handle(  # pylint: disable=too-many-locals,too-many-branches,too-many-statements
        self, reader, writer
    ):
        shared = push.share_key(
            push._hex_md5(SESSION_ID.encode(), upper=False), SERIAL.encode()
        )
        r1 = r3 = 0
        serial = SERIAL.encode()
        mqtt = False
        while True:
            try:
                first, payload = await push._read_packet(reader)
            except asyncio.IncompleteReadError:
                return
            command = first >> 4
            self.requests.append(command)
            ok = bytes([1, 1, 0, 0])
            # LBS commands and MQTT packets share first bytes
            if first == push.MQTT_CONNECT and payload.startswith(
                push._lenstring(b"MQTT")
            ):
                mqtt = True
                self.connect = payload
                self.connects.append(payload)
                code = self.connacks.pop(0) if self.connacks else 0
                writer.write(bytes([push.MQTT_CONNACK, 2, 0, code]))
            elif mqtt and first == push.MQTT_SUBSCRIBE:
                writer.write(bytes([push.MQTT_SUBACK, 3]) + payload[:2] + b"\x01")
                for packet in self.after_subscribe:
                    writer.write(packet)
            elif mqtt and first == push.MQTT_PUBACK:
                self.puback.set()
            elif mqtt and first == push.MQTT_PINGREQ:
                self.pings += 1
                writer.write(bytes([push.MQTT_PINGRESP, 0]))
            elif mqtt:
                pass
            elif self.reject and command == self.reject[0]:
                writer.write(
                    frame(
                        push.RESPONSES[command] << 4, bytes([1, 1, 0, self.reject[1]])
                    )
                )
            elif command == push.AUTH_I:
                r1 = payload[-33]
                writer.write(
                    frame(
                        0x20,
                        bytes([1, 3, 0, 0, 0x22])
                        + push.sign(serial + bytes([r1, 0x22]), shared),
                    )
                )
            elif command in (push.AUTH_III_CREATE, push.AUTH_III_EXISTING):
                r3 = payload[3]
                master = self.master = push.master_key(
                    bytes([r1, 0x22, r3, 0x44]), shared
                )
                body = bytes([1, 1, 0, 0, 0x44])
                if command == push.AUTH_III_CREATE:
                    body += b"\x30" + push.encrypt(master, DEVICE_ID)
                else:
                    assert payload[5:37] == DEVICE_ID
                body += (
                    b"\x20"
                    + push.encrypt(master, SESSION_KEY)
                    + push.sign(serial + bytes([r3, 0x44]), shared)
                )
                writer.write(frame((command + 2) << 4, body))
            elif command == push.REFRESH_I:
                master = self.master
                nonce = push.decrypt(master, payload[-16:])
                writer.write(
                    frame(
                        0x80, ok + push.encrypt(master, nonce + b"\x55" + SESSION_KEY)
                    )
                )
            elif command == push.DAS:
                assert (
                    json.loads(push.decrypt(SESSION_KEY, payload[3:]))["DevSerial"]
                    == SERIAL
                )
                info = {
                    "Type": "DAS",
                    "DasInfo": {"Address": "127.0.0.1", "Port": self.port},
                }
                writer.write(
                    frame(
                        0xB0, ok + push.encrypt(SESSION_KEY, json.dumps(info).encode())
                    )
                )
            await writer.drain()


async def run(server, state):
    await server.start()
    messages: list[dict] = []
    states: list[dict] = []

    async def credentials():
        return "127.0.0.1", server.port, SERIAL, SESSION_ID

    client = push.Push(credentials, messages.append, state, states.append)
    task = asyncio.create_task(client.run())
    try:
        async with asyncio.timeout(5):
            await server.puback.wait()
            while not messages:
                await asyncio.sleep(0.01)
    finally:
        task.cancel()
        server.server.close()
    return client, messages, states


async def test_new_device():
    server = FakeServer()
    client, messages, states = await run(server, {})
    assert server.requests[:3] == [push.AUTH_I, push.AUTH_III_CREATE, push.DAS]
    assert messages == [{"alarmType": "x", "pic": "https://p"}]
    assert client.keepalive == 60
    assert states[-1]["devid"] == DEVICE_ID.hex()
    assert states[-1]["dev_serial"] == SERIAL
    # client ID, will topic, will payload, username
    size = struct.unpack(">H", server.connect[10:12])[0]
    assert server.connect[12 : 12 + size] == DEVICE_ID
    assert server.connect.endswith(push._lenstring(SERIAL.encode()))
    assert f"/Basic/pu2cenplt/{SERIAL}/firstconnect".encode() in server.connect


async def test_known_device_refreshes():
    state = {
        "dev_serial": SERIAL,
        "session_key": push._hex_md5(SESSION_ID.encode(), upper=False).decode(),
        "devid": DEVICE_ID.hex(),
        "masterkey": "B130C5D0C2CD374E",
        "update_time": 2e9,
    }
    server = FakeServer()
    _, messages, states = await run(server, state)
    assert server.requests[:3] == [push.REFRESH_I, push.REFRESH_III, push.DAS]
    assert messages and not states


async def test_other_session_authenticates_existing_device():
    state = {
        "dev_serial": SERIAL,
        "session_key": "old",
        "devid": DEVICE_ID.hex(),
        "masterkey": "X",
    }
    server = FakeServer()
    _, messages, states = await run(server, state)
    assert server.requests[:3] == [push.AUTH_I, push.AUTH_III_EXISTING, push.DAS]
    assert messages and states[-1]["devid"] == DEVICE_ID.hex()


async def test_unknown_device_is_forgotten():
    state = {"dev_serial": SERIAL, "devid": DEVICE_ID.hex()}
    server = FakeServer(reject=(push.AUTH_III_EXISTING, 4))
    await server.start()

    async def credentials():
        return "127.0.0.1", server.port, SERIAL, SESSION_ID

    client = push.Push(credentials, lambda m: None, state)
    with pytest.raises(push.Rejected):
        await client._connect_once()
    assert server.server
    server.server.close()
    # what run() does after this error
    client._save(devid=None, masterkey=None)
    assert "devid" not in client.state


@pytest.mark.parametrize(
    ("ext", "expected"),
    [
        (
            "1,2025-07-18 02:02:20,FT1077491,0,13371,,,,,0,4b58,0,,0,,MD86,,DS-K3SL606,,2401",
            {"type": "alarm", "serial": "FT1077491", "channel": 0, "alarm_type": 13371},
        ),
        (
            "3,3,2026-01-01 10:00:00,Q1,1",
            {"type": "call", "serial": "Q1", "channel": 1, "status": "ringing"},
        ),
        (
            "3,20,2026-01-01 10:00:00,Q1,1",
            {"type": "call", "serial": "Q1", "channel": 1, "status": "idle"},
        ),
        (
            "3,100,2026-01-01 10:00:00,Q1,",
            {
                "type": "call",
                "serial": "Q1",
                "channel": None,
                "status": "call in progress",
            },
        ),
        ("3,30,eyJmZWF0dXJlQ29kZSI6ImFsbCJ9", {"type": "other"}),
        (
            "14,2026-01-01 10:00:00,Q2,1,5,abc,1,",
            {"type": "call", "serial": "Q2", "channel": 1, "status": "ringing"},
        ),
        (
            "14,2026-01-01 10:00:00,Q2,1,5,abc,3,",
            {"type": "call", "serial": "Q2", "channel": 1, "status": "idle"},
        ),
        (
            '99,1,deviceOffline,{"deviceSerial":"Q3","a":1}',
            {"type": "offline", "serial": "Q3"},
        ),
        ("2,x,Q1,1,1,1", {"type": "other"}),
        ("", {"type": "other"}),
    ],
)
def test_parse_message(ext, expected):
    assert push.parse_message({"ext": ext, "alert": "text"}) == expected


def test_parse_status_message():
    ext = json.dumps(
        {
            "x-type": "status_change",
            "deviceSerial": "Q4-7",
            "ModuleControlStatusChange": {},
        }
    )
    parsed = push.parse_message({"ext": ext})
    assert (
        parsed["type"] == "status"
        and parsed["serial"] == "Q4"
        and parsed["kind"] == "status_change"
    )


async def test_reconnects_after_any_error(monkeypatch):
    calls = 0

    async def credentials():
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("HTTP 401")
        raise asyncio.CancelledError

    monkeypatch.setattr(push, "RETRY_STEP", 0)
    with pytest.raises(asyncio.CancelledError):
        await push.Push(credentials, lambda m: None).run()
    assert calls == 2


def publish(domain, command, plain):
    topic = push._lenstring(f"/{SERIAL}/{domain}/{command}".encode())
    return frame(0x32, topic + b"\0\7" + push.encrypt(SESSION_KEY, plain))


async def run_until(server, condition, on_message=None, monkeypatch=None):
    await server.start()
    if monkeypatch:
        monkeypatch.setattr(push, "RETRY_STEP", 0)
    messages: list[dict] = []

    def receive(message):
        if on_message:
            on_message(message)
        messages.append(message)

    async def credentials():
        return "127.0.0.1", server.port, SERIAL, SESSION_ID

    task = asyncio.create_task(push.Push(credentials, receive).run())
    try:
        async with asyncio.timeout(5):
            while not condition(messages):
                await asyncio.sleep(0.01)
    finally:
        task.cancel()
        assert server.server
        server.server.close()
    return messages


async def test_invalid_messages_keep_the_connection():
    def boom(message):
        if message.get("boom"):
            raise RuntimeError("bug in the callback")

    server = FakeServer(
        after_subscribe=[
            publish(9000, 1, b"x"),
            envelope(9000, 1, 1, b"[1]"),
            envelope(9000, 1, 2, b"{not json"),
            envelope(9000, 1, 3, b'{"boom":1}'),
            envelope(9000, 1, 4, b'{"ok":1}'),
        ]
    )
    messages = await run_until(server, lambda m: {"ok": 1} in m, boom)
    assert messages == [{"ok": 1}]
    assert len(server.connects) == 1


async def test_forced_offline_reconnects(monkeypatch):
    server = FakeServer(after_subscribe=[envelope(1000, 3, 1, b"{}")])
    await run_until(
        server, lambda m: len(server.connects) >= 2, monkeypatch=monkeypatch
    )


async def test_keepalive_ping():
    server = FakeServer(
        after_subscribe=[envelope(1000, 1, 1, b'{"KeepAlive":{"Interval":1}}')]
    )
    await run_until(server, lambda m: server.pings >= 2)
    assert len(server.connects) == 1


async def test_session_exists_resumes_session(monkeypatch):
    server = FakeServer(connacks=[4])
    await run_until(
        server, lambda m: len(server.connects) >= 2, monkeypatch=monkeypatch
    )
    # connect flags: clean session and will first, then username only
    assert server.connects[0][7] == 0xAE
    assert server.connects[1][7] == 0x80
