"""Hide credentials, personal data and device serial numbers in logs, the logs are public."""

import ipaddress
import json
import re
from base64 import b64decode
from typing import Any

# credentials and personal data in responses of the cloud and in messages
SECRET_KEYS = {
    "apiKey",
    "authCode",
    "confusedEmail",
    "confusedPhone",
    "confusedUsername",
    "customno",
    "email",
    "encryptPwd",
    "externalIp",
    "handler",
    "location",
    "netIp",
    "password",
    "phone",
    "refreshSessionId",
    "rfSessionId",
    "secretKey",
    "sessionId",
    "signId",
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
IPV4 = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])")
SECRET_IN_TEXT = re.compile(
    r'(\\*"(?:' + "|".join(SECRET_KEYS) + r')\\*"\s*:\s*\\*")([^"\\]*)'
)


def mask_serial(serial: Any) -> str:
    """Keep the last 3 characters of a serial or a secret to tell them apart, hide short ones."""
    serial = str(serial)
    return "***" + serial[-3:] if len(serial) >= 8 else "***"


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
    text = SECRET_IN_TEXT.sub(lambda m: m[1] + mask_serial(m[2]), mask_serials(text))
    text = IPV4.sub(_mask_public_ip, text)
    return re.sub(r"https?://[^\s,]+", "<url>", text)


def _mask_public_ip(match: re.Match[str]) -> str:
    """Keep LAN addresses and masks, they say nothing outside the network, and the last byte."""
    try:
        is_global = ipaddress.ip_address(match[0]).is_global
    except ValueError:
        return match[0]
    return _mask_ip(match[0]) if is_global else match[0]


def _mask_ip(ip: str) -> str:
    return "***." + ip.rsplit(".", 1)[1]


def _redact_item(key: str, value: Any, serials: set[str]) -> Any:
    if key in SECRET_KEYS and value:
        if isinstance(value, str) and IPV4.fullmatch(value):
            return _mask_ip(value)
        return mask_serial(value)
    if _is_serial_key(key) and isinstance(value, str) and value:
        return mask_serial(value)
    if key == "ext" and isinstance(value, str):
        return _redact_ext(value)
    return _redact(value, serials)
