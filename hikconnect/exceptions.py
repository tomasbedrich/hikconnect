class HikConnectError(Exception):
    pass


class LoginError(HikConnectError, ValueError):
    pass


class CaptchaRequired(LoginError):
    pass


class DeviceOffline(HikConnectError):
    pass


class UnlockError(HikConnectError):
    pass


class CallError(HikConnectError):
    pass


class IsapiError(HikConnectError):
    pass


class SnapshotError(HikConnectError):
    pass


class StreamError(HikConnectError):
    pass


class PushError(HikConnectError):
    pass
