"""
Push messages of the Hik-Connect cloud, the "LongLink" of the app.

An EZVIZ MQTT 3.1.1 broker behind an encrypted handshake with an LBS server: the LBS
authenticates the client (a share key derived from the session ID), gives it a device ID, a master
key and a session key, then redirects it to a DAS broker. MQTT payloads are AES-128-CBC encrypted
with the session key. Reverse-engineered from libezLongLink.so of the Hik-Connect app 7.0.220,
same protocol as the EZVIZ "channel 99" documented by pyEzvizApi, see
https://github.com/tomasbedrich/home-assistant-hikconnect/issues/86
"""

import asyncio
import hashlib
import hmac
import json
import logging
import os
import re
import struct
import time
from base64 import b64decode
from typing import Any, Callable

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from hikconnect.exceptions import PushError

log = logging.getLogger(__name__)

CONNECT_TIMEOUT = 10
# wait_assign_response reads with 5000 ms timeouts
RESPONSE_TIMEOUT = 10
# ezdev_sdk_kernel_init default, the broker may change it by domain 1000 command 1
KEEPALIVE = 30
# load_push_devinfo reuses a master key for 3 days only
MASTER_KEY_MAX_AGE = 3 * 24 * 3600
# cnt_lbs_redirect_do backs off by 2 s times the failed attempts, up to 120 s
RETRY_STEP = 2
RETRY_MAX = 120
MAX_PACKET = 1 << 20

IV = b"01234567" + bytes(8)
SALT = b"www.88075998.com"
SDK_VERSION = "V2.4.0"

# LBS commands, see RESPONSES
AUTH_I = 1
AUTH_III_EXISTING = 3
AUTH_III_CREATE = 4
REFRESH_I = 7
REFRESH_III = 9
DAS = 10
RESPONSES = {AUTH_I: 2, AUTH_III_EXISTING: 5, AUTH_III_CREATE: 6, REFRESH_I: 8, DAS: 11}
# platform status + 10000, see FUN_00115e88
ERROR_INVALID_AUTHCODE = 10001
ERROR_UNKNOWN_DEVICE = 10004
ERROR_INVALID_AUTHCODE_2 = 10005
ERROR_INVALID_MASTER_KEY = 10010

DOMAIN_CONTROL = 1000
DOMAIN_MOBILE = 9000
CMD_KEEPALIVE = 1
CMD_FORCE_OFFLINE = 3
CMD_MESSAGE = 1

MQTT_CONNECT = 0x10
MQTT_CONNACK = 0x20
MQTT_PUBLISH = 0x30
MQTT_PUBACK = 0x40
MQTT_SUBSCRIBE = 0x82
MQTT_SUBACK = 0x90
MQTT_PINGREQ = 0xC0
MQTT_PINGRESP = 0xD0
MQTT_DISCONNECT = 0xE0


class ForcedOffline(PushError):
    """Domain 1000 command 3 of the broker."""


class Rejected(PushError):
    """The LBS server refused a request, `code` is the error of the app (10000 + status)."""

    def __init__(self, code: int):
        super().__init__(f"Push server rejected the request with code {code}")
        self.code = code


def encrypt(key: bytes, data: bytes) -> bytes:
    padder = padding.PKCS7(128).padder()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(IV)).encryptor()
    return (
        encryptor.update(padder.update(data) + padder.finalize()) + encryptor.finalize()
    )


def decrypt(key: bytes, data: bytes) -> bytes:
    if not data or len(data) % 16:
        raise PushError(f"Invalid length of encrypted data: {len(data)}")
    decryptor = Cipher(algorithms.AES(key), modes.CBC(IV)).decryptor()
    unpadder = padding.PKCS7(128).unpadder()
    try:
        return (
            unpadder.update(decryptor.update(data) + decryptor.finalize())
            + unpadder.finalize()
        )
    except ValueError as e:
        raise PushError("Invalid padding of encrypted data") from e


def _hex_md5(data: bytes, upper: bool = True) -> bytes:
    digest = hashlib.md5(data).hexdigest()
    return (digest.upper() if upper else digest).encode()


def share_key(session_key: bytes, subserial: bytes, upper: bool = True) -> bytes:
    """FUN_0012ef00, `session_key` is the lowercase hex MD5 of the session ID."""
    first = _hex_md5(session_key + subserial, upper)
    return _hex_md5(_hex_md5(first + SALT))


def master_key(nonces: bytes, shared: bytes) -> bytes:
    """FUN_0012f22c, 16 uppercase hex characters used as an AES-128 key."""
    return hashlib.sha384(nonces + shared).digest()[:8].hex().upper().encode()


def sign(data: bytes, shared: bytes) -> bytes:
    return hmac.digest(shared, hashlib.sha256(data).digest(), "sha256")


def _varint(length: int) -> bytes:
    out = bytearray()
    while True:
        digit, length = length & 0x7F, length >> 7
        out.append(digit | (0x80 if length else 0))
        if not length:
            return bytes(out)


async def _read_packet(
    reader: asyncio.StreamReader, first: int | None = None
) -> tuple[int, bytes]:
    """One LBS frame or MQTT packet, both have the MQTT fixed header."""
    if first is None:
        first = (await reader.readexactly(1))[0]
    length = 0
    for shift in range(0, 28, 7):
        digit = (await reader.readexactly(1))[0]
        length |= (digit & 0x7F) << shift
        if not digit & 0x80:
            break
    else:
        raise PushError("Malformed packet length")
    if length > MAX_PACKET:
        raise PushError(f"Packet too long: {length}")
    return first, await reader.readexactly(length)


def _lenstring(data: bytes) -> bytes:
    return struct.pack(">H", len(data)) + data


class _Lbs:
    """The handshake with the LBS server, see lbs_redirect* of the app."""

    def __init__(self, reader, writer, subserial: bytes):
        self.reader = reader
        self.writer = writer
        self.subserial = subserial

    async def send(self, command: int, payload: bytes) -> None:
        self.writer.write(bytes([command << 4]) + _varint(len(payload)) + payload)
        await self.writer.drain()

    async def exchange(self, command: int, payload: bytes) -> bytes:
        await self.send(command, payload)
        async with asyncio.timeout(RESPONSE_TIMEOUT):
            first, response = await _read_packet(self.reader)
        if first >> 4 != RESPONSES[command]:
            raise PushError(f"Unexpected LBS response {first >> 4} to {command}")
        # the app skips 3 version bytes without checking them
        if len(response) < 4:
            raise PushError(f"Truncated LBS response to {command}")
        if response[3]:
            raise Rejected(10000 + response[3])
        return response[4:]

    def _check(self, signature: bytes, data: bytes, shared: bytes) -> None:
        if not hmac.compare_digest(signature, sign(self.subserial + data, shared)):
            raise PushError("Invalid signature of the LBS response")

    async def authenticate(
        self, shared: bytes, device_id: bytes | None
    ) -> tuple[bytes, bytes, bytes]:
        """Return the device ID, master key and session key, a new device ID if none is given."""
        r1, r3 = os.urandom(2)
        payload = (
            bytes([1, 3, 0, 2, len(self.subserial)]) + self.subserial + bytes([r1])
        )
        response = await self.exchange(
            AUTH_I, payload + sign(self.subserial + bytes([r1]), shared)
        )
        if len(response) != 33:
            raise PushError(f"Invalid length of AUTH-II: {len(response)}")
        r2 = response[0]
        self._check(response[1:], bytes([r1, r2]), shared)

        signature = sign(self.subserial + bytes([r2, r3]), shared)
        if device_id is None:
            response = await self.exchange(
                AUTH_III_CREATE, bytes([1, 1, 0, r3]) + signature
            )
            if len(response) != 115 or response[1] != 48 or response[50] != 32:
                raise PushError(
                    f"Invalid AUTH-IV of a new device, length {len(response)}"
                )
            master = master_key(bytes([r1, r2, r3, response[0]]), shared)
            device_id = decrypt(master, response[2:50])
            session = decrypt(master, response[51:83])
            tail = response[83:]
        else:
            payload = bytes([1, 1, 0, r3, 32]) + device_id + signature
            response = await self.exchange(AUTH_III_EXISTING, payload)
            if len(response) != 66 or response[1] != 32:
                raise PushError(
                    f"Invalid AUTH-IV of an existing device, length {len(response)}"
                )
            master = master_key(bytes([r1, r2, r3, response[0]]), shared)
            session = decrypt(master, response[2:34])
            tail = response[34:]
        self._check(tail, bytes([r3, response[0]]), shared)
        if len(device_id) != 32 or len(session) != 16:
            raise PushError("Invalid length of the device ID or session key")
        return device_id, master, session

    async def refresh(self, device_id: bytes, master: bytes) -> bytes:
        """Return a new session key for a known device ID and master key."""
        r1 = os.urandom(1)
        payload = (
            bytes([1, 1, 0, len(self.subserial)]) + self.subserial + b"\x20" + device_id
        )
        response = await self.exchange(REFRESH_I, payload + encrypt(master, r1))
        plain = decrypt(master, response)
        if len(plain) != 18 or plain[:1] != r1:
            raise PushError("Invalid REFRESH-II")
        await self.send(REFRESH_III, bytes([1, 1, 0]) + encrypt(master, plain[1:2]))
        return plain[2:]

    async def das(self, session: bytes) -> dict:
        """Return the broker: Address, Port, UdpPort, Domain and ServerID."""
        request = {"DevSerial": self.subserial.decode(), "Type": "DAS", "Mode": 4}
        payload = bytes([1, 1, 0]) + encrypt(
            session, json.dumps(request, separators=(",", ":")).encode()
        )
        response = json.loads(decrypt(session, await self.exchange(DAS, payload)))
        if response.get("Type") != "DAS" or not isinstance(
            response.get("DasInfo"), dict
        ):
            raise PushError(f"Invalid DAS response: {response}")
        return response["DasInfo"]


# credentials and personal data in responses of the cloud and in messages
SECRET_KEYS = {
    "apiKey",
    "confusedEmail",
    "confusedPhone",
    "confusedUsername",
    "email",
    "externalIp",
    "handler",
    "netIp",
    "password",
    "phone",
    "refreshSessionId",
    "rfSessionId",
    "secretKey",
    "sessionId",
    "userCode",
    "userId",
    "username",
    "wanIp",
}
# also in a JSON escaped in another JSON; a serial has a digit, `<isSupportSerial>true` has not
SERIAL_IN_TEXT = re.compile(
    r"(?i)(serial\w*(?:\\*[\"']?\s*[:=]\s*\\*[\"']?|>))(?=[A-Za-z-]*\d)([A-Za-z0-9-]{4,})"
)
EXT_SERIAL_FIELD = {"1": 2, "3": 3, "14": 2}
SECRET_IN_TEXT = re.compile(
    r'(\\*"(?:' + "|".join(SECRET_KEYS) + r')\\*"\s*:\s*\\*")[^"\\]*'
)


def mask_serial(serial: Any) -> str:
    """Keep the last 3 characters of a device serial number, the logs are public."""
    serial = str(serial)
    return "***" + serial[-3:] if len(serial) > 3 else "***"


def mask_serials(text: str) -> str:
    """Mask serial numbers in a JSON or XML text."""
    return SERIAL_IN_TEXT.sub(lambda m: m[1] + mask_serial(m[2]), text)


def _redact_ext(ext: str) -> str:
    """Mask the serial in the `ext` of a push message, JSON or comma separated."""
    if ext.startswith("{"):
        try:
            return json.dumps(redact(json.loads(ext)))
        except ValueError:
            return redact(ext)
    fields = ext.split(",")
    if fields[0] == "99" and len(fields) >= 4:
        return redact(mask_serials(ext))
    index = EXT_SERIAL_FIELD.get(fields[0])
    serial = fields[index] if index is not None and len(fields) >= 5 else None
    for i, field in enumerate(fields):
        try:
            fields[i] = json.dumps(redact(json.loads(b64decode(field, validate=True))))
        except ValueError:
            if serial:
                fields[i] = field.replace(serial, mask_serial(serial))
    return redact(",".join(fields))


def redact(value: Any) -> Any:
    """Hide credentials, personal data and links (they can carry tokens), the logs are public."""
    serials: set[str] = set()
    _collect_serials(value, serials)
    return _redact(value, serials)


def redact_error(exc: BaseException) -> str:
    """Text of an error for a log, a ClientResponseError carries the URL and the session headers."""
    return redact(str(exc)) or type(exc).__name__


def _collect_serials(value: Any, serials: set[str]) -> None:
    if isinstance(value, dict):
        for k, v in value.items():
            if _is_serial_key(k) and isinstance(v, str) and len(v) > 3:
                serials.add(v)
            _collect_serials(v, serials)
    elif isinstance(value, list):
        for v in value:
            _collect_serials(v, serials)


def _is_serial_key(key: Any) -> bool:
    return isinstance(key, str) and key.lower().endswith("serial")


def _redact(value: Any, serials: set[str]) -> Any:
    if isinstance(value, dict):
        return {
            _redact_text(k, serials): _redact_item(k, v, serials)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_redact(v, serials) for v in value]
    if isinstance(value, str):
        return _redact_text(value, serials)
    return value


def _redact_text(text: Any, serials: set[str]) -> Any:
    if not isinstance(text, str):
        return text
    for serial in serials:
        text = text.replace(serial, mask_serial(serial))
    text = SECRET_IN_TEXT.sub(r"\1***", mask_serials(text))
    return re.sub(r"https?://[^\s,]+", "<url>", text)


def _redact_item(key: str, value: Any, serials: set[str]) -> Any:
    if key in SECRET_KEYS and value:
        return "***"
    if _is_serial_key(key) and isinstance(value, str) and value:
        return mask_serial(value)
    if key == "ext" and isinstance(value, str):
        return _redact_ext(value)
    return _redact(value, serials)


class Push:  # pylint: disable=too-many-instance-attributes,too-few-public-methods
    """
    Receive messages of the account until cancelled, reconnecting after failures.

    `state` keeps the device ID and master key between restarts, like mobileConfig.conf of the
    app - a new device ID is created without it. `on_state` is called with it after a change, it
    should be saved. `on_message` is called with the decoded JSON of each message.
    `credentials` returns the LBS host, port, the subserial and the session ID, it is called
    before each connection, so it may refresh them.
    """

    def __init__(
        self,
        credentials: Callable,
        on_message: Callable[[dict], None],
        state: dict | None = None,
        on_state: Callable[[dict], None] | None = None,
    ):
        self.credentials = credentials
        self.on_message = on_message
        self.state = dict(state or {})
        self.on_state = on_state
        self.connected = asyncio.Event()
        self.keepalive = KEEPALIVE
        self._first_connect = True
        self._upper = True
        # CONNACK 4 ("session exist" in das_reg) - the app connects without a clean session
        self._resume_session = False
        self._last_seq: int | None = None

    async def run(self) -> None:
        failures = 0
        while True:
            try:
                await self._connect_once()
            except Rejected as e:
                if e.code == ERROR_UNKNOWN_DEVICE:
                    log.info(
                        "Push device ID is unknown to the server, a new one will be created"
                    )
                    self._save(devid=None, masterkey=None)
                elif e.code == ERROR_INVALID_MASTER_KEY:
                    log.info("Push master key is invalid, authenticating again")
                    self._save(masterkey=None)
                else:
                    log.warning("Push connection rejected with code %s", e.code)
                failures += 1
            except (OSError, EOFError, TimeoutError, ValueError, PushError) as e:
                log.warning("Push connection failed: %r", e)
                failures += 1
            except Exception:  # pylint: disable=broad-exception-caught
                # e.g. an HTTP error of the registration, the push must not stop for good
                log.exception("Push connection failed unexpectedly")
                failures += 1
            if self.connected.is_set():
                # it worked until now, reconnect soon
                failures = 1
                self.connected.clear()
            delay = min(RETRY_STEP * failures, RETRY_MAX)
            log.debug(
                "Push reconnects in %s s (failures in a row: %s)", delay, failures
            )
            await asyncio.sleep(delay)

    def _save(self, **changes) -> None:
        for key, value in changes.items():
            if value is None:
                self.state.pop(key, None)
            else:
                self.state[key] = value
        if self.on_state:
            self.on_state(dict(self.state))

    async def _connect_once(self) -> None:
        host, port, subserial, session_id = await self.credentials()
        subserial = subserial.encode()
        session_key = hashlib.md5(session_id.encode()).hexdigest().encode()
        log.debug(
            "Connecting to push LBS %s:%s as '%s'",
            host,
            port,
            re.sub(r"^(MOBILE:[^:]*:)[^:]+", r"\1***", subserial.decode()),
        )
        async with asyncio.timeout(CONNECT_TIMEOUT):
            reader, writer = await asyncio.open_connection(host, port)
        try:
            session, broker = await self._handshake(
                _Lbs(reader, writer, subserial), session_key
            )
        finally:
            writer.close()
        log.debug(
            "Connecting to push broker %s:%s", broker.get("Address"), broker.get("Port")
        )
        async with asyncio.timeout(CONNECT_TIMEOUT):
            reader, writer = await asyncio.open_connection(
                broker["Address"], broker["Port"]
            )
        try:
            await self._mqtt(reader, writer, subserial, session, host)
        finally:
            # a new connection with the same client ID is not refused as "session exist"
            writer.write(bytes([MQTT_DISCONNECT, 0]))
            writer.close()

    async def _handshake(self, lbs: _Lbs, session_key: bytes) -> tuple[bytes, dict]:
        """load_push_devinfo + FUN_00115e88: refresh if possible, otherwise authenticate."""
        state = self.state
        same_identity = state.get("dev_serial") == lbs.subserial.decode()
        device_id = (
            bytes.fromhex(state["devid"])
            if same_identity and "devid" in state
            else None
        )
        master = state.get("masterkey", "").encode()
        fresh = time.time() - state.get("update_time", 0) < MASTER_KEY_MAX_AGE
        if (
            device_id
            and master
            and state.get("session_key") == session_key.decode()
            and fresh
        ):
            log.debug("Refreshing the push session key")
            session = await lbs.refresh(device_id, master)
        else:
            log.debug(
                "Authenticating push %s, %s share key",
                "device" if device_id else "as a new device",
                "uppercase" if self._upper else "lowercase",
            )
            try:
                device_id, master, session = await lbs.authenticate(
                    share_key(session_key, lbs.subserial, self._upper), device_id
                )
            except Rejected as e:
                # the app tries the lowercase variant once after this error
                if e.code == ERROR_INVALID_AUTHCODE:
                    self._upper = not self._upper
                raise
            self._save(
                dev_serial=lbs.subserial.decode(),
                session_key=session_key.decode(),
                devid=device_id.hex(),
                masterkey=master.decode(),
                update_time=int(time.time()),
            )
        return session, await lbs.das(session)

    async def _mqtt(  # pylint: disable=too-many-locals
        self, reader, writer, subserial: bytes, session: bytes, lbs_host: str
    ) -> None:
        """das_reg + das_yield: connect, subscribe our topics, then receive until disconnected."""
        will = {
            "DevSerial": "",
            "SubSerial": subserial.decode(),
            "FirmwareVersion": "",
            "DevType": "",
            "DevTypeDisplay": "",
            "MAC": "",
            "Status": 0,
            "NickName": "",
            "FirmwareIdentificationCode": "",
            "dev_oeminfo": 0,
            "LbsDomain": lbs_host,
            "RegMode": 0,
            "SDKMainVersion": SDK_VERSION,
            "SDKVersion": {"1000": SDK_VERSION, "9000": "v1.1.0"},
        }
        event = "firstconnect" if self._first_connect else "breakconnect"
        will_topic = f"/Basic/pu2cenplt/{subserial.decode()}/{event}".encode().ljust(
            128, b"\0"
        )
        will_payload = encrypt(
            session, json.dumps(will, separators=(",", ":")).encode()
        )
        device_id = bytes.fromhex(self.state["devid"])
        if self._resume_session:
            # das_light_reg_v2: no clean session, no will
            log.debug("Resuming the existing MQTT session")
            flags, will_fields = 0x80, b""
        else:
            # clean session, will with QoS 1 and retain
            flags = 0x02 | 0x04 | 0x08 | 0x20 | 0x80
            will_fields = _lenstring(will_topic) + _lenstring(will_payload)
        # username without password
        body = (
            _lenstring(b"MQTT") + bytes([4, flags]) + struct.pack(">H", self.keepalive)
        )
        body += _lenstring(device_id) + will_fields + _lenstring(subserial)
        writer.write(bytes([MQTT_CONNECT]) + _varint(len(body)) + body)
        async with asyncio.timeout(RESPONSE_TIMEOUT):
            first, packet = await _read_packet(reader)
        if first != MQTT_CONNACK or len(packet) != 2:
            raise PushError(f"Unexpected response to MQTT CONNECT: {first:#x}")
        if packet[1]:
            self._resume_session = packet[1] == 4
            raise PushError(f"MQTT connection refused with code {packet[1]}")

        topic = b"/" + subserial + b"/#"
        body = struct.pack(">H", 1) + _lenstring(topic) + b"\x01"
        writer.write(bytes([MQTT_SUBSCRIBE]) + _varint(len(body)) + body)
        async with asyncio.timeout(RESPONSE_TIMEOUT):
            first, packet = await _read_packet(reader)
        if first != MQTT_SUBACK or packet[2:] not in (b"\x00", b"\x01"):
            raise PushError(f"MQTT subscription refused: {first:#x} {packet.hex()}")
        self._first_connect = False
        self._resume_session = False
        self.connected.set()
        log.info("Push connected, receiving messages")
        await self._receive_loop(reader, writer, session)

    async def _receive_loop(self, reader, writer, session: bytes) -> None:
        """das_yield: receive until disconnected, keep the connection alive."""
        last_read = last_write = time.monotonic()
        while True:
            try:
                # MQTT wants a packet from us at least once per keepalive interval
                wait = max(0.0, last_write + self.keepalive - time.monotonic())
                async with asyncio.timeout(wait):
                    first = (await reader.readexactly(1))[0]
            except TimeoutError:
                # the app reconnects after 2 keepalive intervals without any packet
                if time.monotonic() - last_read > 2 * self.keepalive:
                    raise PushError("No packet from the push broker") from None
                writer.write(bytes([MQTT_PINGREQ, 0]))
                await writer.drain()
                last_write = time.monotonic()
                continue
            async with asyncio.timeout(RESPONSE_TIMEOUT):
                first, packet = await _read_packet(reader, first)
            last_read = time.monotonic()
            kind = first & 0xF0
            if kind == MQTT_PUBLISH:
                if self._publish(writer, first, packet, session):
                    last_write = last_read
            elif kind != MQTT_PINGRESP:
                log.debug("Ignoring MQTT packet %#x", first)
            await writer.drain()

    def _publish(self, writer, first: int, packet: bytes, session: bytes) -> bool:
        """Handle a PUBLISH, return whether it was acknowledged."""
        qos = (first >> 1) & 3
        if len(packet) < 2:
            log.warning("Ignoring truncated MQTT PUBLISH")
            return False
        size = struct.unpack(">H", packet[:2])[0]
        topic = packet[2 : 2 + size].decode(errors="replace")
        payload = packet[2 + size :]
        if qos:
            packet_id, payload = payload[:2], payload[2:]
            # ponytail: QoS 2 is answered like QoS 1, the broker subscription is QoS 1
            writer.write(bytes([MQTT_PUBACK, 2]) + packet_id)
        try:
            self._receive(topic, payload, session)
        except ForcedOffline:
            raise
        except (ValueError, TypeError, AttributeError, struct.error, PushError) as e:
            log.warning("Ignoring invalid push message: %s", redact_error(e))
        return bool(qos)

    def _receive(self, topic: str, payload: bytes, session: bytes) -> None:
        """FUN_001180b4 + mobile_domain_data_route_cb."""
        match = re.fullmatch(r"/([^/]+)/(\d+)/(\d+)", topic)
        if not match:
            raise PushError("Unexpected topic")
        domain, command = int(match[2]), int(match[3])
        plain = decrypt(session, payload)
        if len(plain) < 2:
            raise PushError("Truncated push message")
        size = struct.unpack(">H", plain[:2])[0]
        if not 0 < size < len(plain) - 1:
            raise PushError(f"Invalid metadata length {size} of {len(plain)} B")
        meta = json.loads(plain[2 : 2 + size].rstrip(b"\0"))
        if not isinstance(meta, dict):
            raise PushError("Invalid metadata of a push message")
        body = plain[2 + size :].split(b"\0", 1)[0]
        log.debug(
            "Push message: domain %s, command %s, seq %s, version %s, %s B",
            domain,
            command,
            meta.get("Seq"),
            meta.get("CmdVer"),
            len(body),
        )
        if domain == DOMAIN_CONTROL and command == CMD_KEEPALIVE:
            interval = json.loads(body).get("KeepAlive", {}).get("Interval")
            if isinstance(interval, int) and 0 < interval < 0x10000:
                log.debug("Push keepalive interval set to %s s", interval)
                self.keepalive = interval
        elif domain == DOMAIN_CONTROL and command == CMD_FORCE_OFFLINE:
            raise ForcedOffline("Forced offline by the server")
        elif domain == DOMAIN_MOBILE and command == CMD_MESSAGE:
            # The app answers on /9000/2, pyEzvizApi found the EZVIZ broker disconnects after
            # such an answer, so there is none. A repeated sequence would show a missing answer.
            if meta.get("Seq") == self._last_seq:
                log.info(
                    "Push message repeated with the same sequence %s", self._last_seq
                )
            self._last_seq = meta.get("Seq")
            message = json.loads(body)
            log.debug("Push message content: %s", redact(message))
            if not isinstance(message, dict):
                raise PushError("Push message is not a JSON object")
            try:
                self.on_message(message)
            except Exception:  # pylint: disable=broad-exception-caught
                log.exception("Handling of a push message failed")
        else:
            log.debug("Ignoring push message of domain %s, command %s", domain, command)


# AnalyzePushMessageManager: notifyType 3 subType, the call status names of HikConnect
CALL_SUBTYPES = {
    "3": "ringing",
    "4": "idle",
    "20": "idle",
    "21": "call in progress",
    "100": "call in progress",
}
# createCatEyeMsg: the call state of type 14
CALL_STATES = {"1": "ringing", "2": "call in progress", "3": "idle"}


def _int(value: str) -> int | None:
    try:
        return int(value)
    except ValueError:
        return None


def parse_message(message: dict) -> dict:  # pylint: disable=too-many-return-statements
    """
    Decode a push message the way HcPushReceiverHandler of the app does.

    Returns a dict with `type`:
    - "call": `serial`, `channel`, `status` - like `HikConnect.get_call_status()`
    - "alarm": `serial`, `channel`, `alarm_type` - the code of AlarmType of the app, e.g. 10002
      motion, 13371 lock open
    - "offline": `serial`
    - "status": `serial`, `kind` - x-type of a JSON status message (alarm panel, indoor station
      modules), `content` is the whole JSON
    - "other": anything else
    """
    ext = message.get("ext")
    if not isinstance(ext, str):
        return {"type": "other"}
    if ext.startswith("{"):
        try:
            content = json.loads(ext)
        except ValueError:
            content = {}
        if isinstance(content, dict) and content.get("x-type"):
            serial = str(content.get("deviceSerial", "")).split("-", maxsplit=1)[0]
            return {
                "type": "status",
                "serial": serial,
                "kind": content["x-type"],
                "content": content,
            }
        return {"type": "other"}
    fields = ext.split(",")
    kind = fields[0]
    if kind == "1" and len(fields) >= 5 and _int(fields[4]) is not None:
        return {
            "type": "alarm",
            "serial": fields[2],
            "channel": _int(fields[3]),
            "alarm_type": int(fields[4]),
        }
    if kind == "3" and len(fields) >= 5 and fields[1] in CALL_SUBTYPES:
        return {
            "type": "call",
            "serial": fields[3],
            "channel": _int(fields[4]),
            "status": CALL_SUBTYPES[fields[1]],
        }
    if kind == "14" and len(fields) >= 7 and fields[6] in CALL_STATES:
        return {
            "type": "call",
            "serial": fields[2],
            "channel": _int(fields[3]),
            "status": CALL_STATES[fields[6]],
        }
    # 99,<id>,deviceOffline,{"deviceSerial": ...}
    if kind == "99" and len(fields) >= 4 and fields[2] == "deviceOffline":
        try:
            return {
                "type": "offline",
                "serial": json.loads(",".join(fields[3:]))["deviceSerial"],
            }
        except (ValueError, KeyError, TypeError):
            pass
    return {"type": "other"}
