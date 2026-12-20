"""VeSync authenticator-code flow captured from the official account website."""

from __future__ import annotations

from dataclasses import dataclass
from http import HTTPStatus
import secrets
from typing import Any
from uuid import uuid4

from aiohttp import ClientError, ClientSession, ClientTimeout
from pyvesync.const import API_BASE_URL_EU, API_BASE_URL_US, NON_EU_COUNTRY_CODES
from pyvesync.models.vesync_models import RequestGetTokenModel, RequestLoginTokenModel

_ACCOUNT_GLOBAL = "https://accountapi.vesync.com"
_ACCOUNT_EU = "https://accountapi.vesync.eu"
_AUTH_ENDPOINT = "/globalPlatform/api/accountAuth/v1/authByPWDOrOTM"
_MFA_ENDPOINT = "/globalPlatform/api/accountAuth/v1/authBy2fa"
_LOGIN_ENDPOINT = "/user/api/accountManage/v1/loginByAuthorizeCode4Vesync"
_MFA_REQUIRED_CODE = -11257129
_BIZ_SYSTEM_ID = "28005ad6-fca3-4634-9b43-ac47129c3b70"
_TIMEOUT = ClientTimeout(total=12)


class MFAError(Exception):
    """Base error for the VeSync MFA flow."""


class MFAStageError(MFAError):
    """Report a failed sign-in stage without exposing the server response."""

    def __init__(self, translation_key: str) -> None:
        super().__init__(translation_key)
        self.translation_key = translation_key


class MFAInvalidCode(MFAError):
    """The submitted authenticator code was rejected or expired."""


class MFARateLimited(MFAError):
    """VeSync rate-limited the authentication flow."""


class MFAAccountLocked(MFAError):
    """VeSync reported the account as locked or frozen."""


@dataclass(slots=True, frozen=True)
class MFASession:
    """Authenticated session credentials returned by VeSync."""

    token: str
    account_id: str
    country_code: str
    current_region: str


def region_for_country(country_code: str) -> str:
    """Map an account country to the pyvesync service region."""
    return "US" if country_code.upper() in NON_EU_COUNTRY_CODES else "EU"


def is_mfa_required_error(error: Exception) -> bool:
    """Recognize pyvesync's current MFA-required login error."""
    text = str(error).casefold()
    return (
        "2fa authentication" in text
        or "requires 2fa" in text
        or "authenticator code required" in text
    )


def _web_context(
    *,
    method: str,
    time_zone: str,
    terminal_id: str,
    app_id: str,
    account_id: str = "common",
) -> dict[str, Any]:
    return {
        "timeZone": time_zone,
        "clientType": "mobile",
        "osInfo": "AndroidOS",
        "phoneOS": "AndroidOS",
        "clientInfo": "Home Assistant",
        "phoneBrand": "HomeAssistant",
        "clientVersion": "V1.0.1",
        "appVersion": "Home Assistant",
        "terminalId": terminal_id,
        "debugMode": False,
        "bizSystemId": _BIZ_SYSTEM_ID,
        "acceptLanguage": "en",
        "traceId": f"HA{secrets.token_hex(10)}",
        "appID": app_id,
        "sourceAppID": app_id,
        "token": "common",
        "accountID": account_id or "common",
        "method": method,
    }


async def _post_json(
    session: ClientSession,
    *,
    base_url: str,
    endpoint: str,
    body: dict[str, Any],
) -> tuple[int, dict[str, Any]]:
    try:
        async with session.post(
            base_url + endpoint,
            json=body,
            allow_redirects=False,
            timeout=_TIMEOUT,
            raise_for_status=False,
        ) as response:
            status = response.status
            if status == HTTPStatus.TOO_MANY_REQUESTS:
                raise MFARateLimited("VeSync rate-limited the authentication request")
            raw = await response.json(content_type=None)
    except (ClientError, TimeoutError, ValueError, TypeError) as exc:
        if endpoint == _AUTH_ENDPOINT:
            raise MFAError("Account host unavailable") from exc
        raise MFAStageError("verification_failed") from exc
    if not isinstance(raw, dict):
        if endpoint == _MFA_ENDPOINT:
            raise MFAStageError("verification_failed")
        raise MFAError("VeSync returned an invalid authentication response")
    if status != HTTPStatus.OK:
        _raise_auth_error(
            status,
            raw,
            stage="verification" if endpoint == _MFA_ENDPOINT else "challenge",
        )
    return status, raw


def _raise_auth_error(status: int, raw: dict[str, Any], *, stage: str) -> None:
    message = str(raw.get("msg") or "").casefold()
    if status == 429 or "too many" in message or "rate limit" in message:
        raise MFARateLimited("VeSync rate-limited the authentication request")
    if "locked" in message or "frozen" in message:
        raise MFAAccountLocked("VeSync reported the account as locked")
    if stage == "exchange" and raw.get("code") == -11265129:
        raise MFAStageError("authorization_expired")
    if stage == "verification" and raw.get("code") == -11231129:
        raise MFAInvalidCode("The authenticator code was rejected or expired")
    if stage == "challenge" and not any(
        word in message for word in ("invalid", "incorrect", "wrong", "expired")
    ):
        # Keep the existing EU fallback before the code has been submitted.
        raise MFAError("Unable to start verification")
    raise MFAStageError(f"{stage}_failed")


async def _exchange_authorize_code(
    session: ClientSession,
    *,
    authorize_code: str,
    country_code: str,
    region: str,
    time_zone: str,
    terminal_id: str,
) -> MFASession:
    base_url = API_BASE_URL_EU if region == "EU" else API_BASE_URL_US
    request = RequestLoginTokenModel(
        method="loginByAuthorizeCode4Vesync",
        authorizeCode=authorize_code,
        terminalId=terminal_id,
        timeZone=time_zone,
        userCountryCode=country_code,
    )
    try:
        async with session.post(
            base_url + _LOGIN_ENDPOINT,
            json=request.to_dict(),
            allow_redirects=False,
            timeout=_TIMEOUT,
            raise_for_status=False,
        ) as response:
            status = response.status
            raw = await response.json(content_type=None)
    except (ClientError, TimeoutError, ValueError, TypeError) as exc:
        raise MFAStageError("exchange_failed") from exc
    if not isinstance(raw, dict) or raw.get("code") != 0:
        _raise_auth_error(
            status, raw if isinstance(raw, dict) else {}, stage="exchange"
        )
    result = raw.get("result")
    if not isinstance(result, dict):
        raise MFAStageError("exchange_failed")
    token = result.get("token")
    account_id = result.get("accountID")
    if (
        not isinstance(token, str)
        or not token
        or not isinstance(account_id, str)
        or not account_id
    ):
        raise MFAStageError("exchange_failed")
    actual_country = result.get("countryCode")
    actual_region = result.get("currentRegion")
    return MFASession(
        token=token,
        account_id=account_id,
        country_code=actual_country
        if isinstance(actual_country, str) and actual_country
        else country_code,
        current_region=actual_region
        if isinstance(actual_region, str) and actual_region
        else region,
    )


def _verification_body(
    first_body: dict[str, Any], first_result: dict[str, Any], otp_code: str
) -> dict[str, Any]:
    """Reuse the challenge's client identity without resending the password."""
    biz_token = first_result.get("bizToken")
    account_id = first_result.get("accountID")
    if not isinstance(biz_token, str) or not biz_token:
        raise MFAError("VeSync MFA challenge did not contain a challenge token")

    verification = {"mfaMethod": "otp", "bizToken": biz_token, "otpCode": otp_code}
    if "context" not in first_body:
        second_body = {
            key: value
            for key, value in first_body.items()
            if key not in ("email", "password", "authProtocolType")
        }
        second_body.update(method="authBy2fa", **verification)
    else:
        second_body = {
            "context": _web_context(
                method="authBy2fa",
                time_zone=first_body["context"]["timeZone"],
                terminal_id=first_body["context"]["terminalId"],
                app_id=first_body["context"]["appID"],
                account_id=account_id
                if isinstance(account_id, str) and account_id
                else "common",
            ),
            "data": verification,
        }
    return second_body


async def _login_on_account_host(  # noqa: PLR0913
    session: ClientSession,
    *,
    account_base: str,
    username: str,
    password: str,
    otp_code: str,
    country_code: str,
    region: str,
    time_zone: str,
) -> MFASession:
    # HU and JP accounts can reject a web-issued authorization code on the app host.
    if account_base in (API_BASE_URL_US, API_BASE_URL_EU):
        first_body = RequestGetTokenModel(
            email=username,
            method="authByPWDOrOTM",
            password=password,
            **(
                {"userCountryCode": country_code, "timeZone": time_zone}
                if country_code == "HU"
                else {}
            ),
        ).to_dict()
        terminal_id = first_body["terminalId"]
    else:
        terminal_id = f"MallWeb-{uuid4()}"
        app_id = secrets.token_hex(4)
        first_body = {
            "context": _web_context(
                method="authByPWDOrOTM",
                time_zone=time_zone,
                terminal_id=terminal_id,
                app_id=app_id,
            ),
            "data": {
                "password": RequestGetTokenModel.hash_password(password),
                "email": username,
                "authProtocolType": "generic",
            },
        }

    status, first = await _post_json(
        session, base_url=account_base, endpoint=_AUTH_ENDPOINT, body=first_body
    )
    first_result = first.get("result")
    if not isinstance(first_result, dict):
        first_result = {}
    if first.get("code") == 0:
        authorize_code = first_result.get("authorizeCode")
        if isinstance(authorize_code, str) and authorize_code:
            return await _exchange_authorize_code(
                session,
                authorize_code=authorize_code,
                country_code=country_code,
                region=region,
                time_zone=time_zone,
                terminal_id=terminal_id,
            )
        raise MFAError("VeSync password response did not contain an authorization code")
    if first.get("code") != _MFA_REQUIRED_CODE:
        _raise_auth_error(status, first, stage="challenge")

    second_body = _verification_body(first_body, first_result, otp_code)
    status, second = await _post_json(
        session, base_url=account_base, endpoint=_MFA_ENDPOINT, body=second_body
    )
    if second.get("code") != 0:
        _raise_auth_error(status, second, stage="verification")
    second_result = second.get("result")
    if not isinstance(second_result, dict):
        second_result = {}
    authorize_code = second_result.get("authorizeCode")
    if not isinstance(authorize_code, str) or not authorize_code:
        raise MFAStageError("verification_failed")

    return await _exchange_authorize_code(
        session,
        authorize_code=authorize_code,
        country_code=country_code,
        region=region,
        time_zone=time_zone,
        terminal_id=terminal_id,
    )


async def async_login_with_otp(
    session: ClientSession,
    *,
    username: str,
    password: str,
    otp_code: str,
    country_code: str,
    time_zone: str,
) -> MFASession:
    """Complete the verified VeSync password + authenticator flow."""
    country_code = country_code.upper()
    region = region_for_country(country_code)
    app_host = {"HU": API_BASE_URL_EU, "JP": API_BASE_URL_US}.get(country_code)
    try:
        return await _login_on_account_host(
            session,
            account_base=app_host or _ACCOUNT_GLOBAL,
            username=username,
            password=password,
            otp_code=otp_code,
            country_code=country_code,
            region=region,
            time_zone=time_zone,
        )
    except (MFAInvalidCode, MFARateLimited, MFAAccountLocked, MFAStageError):
        raise
    except MFAError:
        if app_host or region != "EU":
            raise
    return await _login_on_account_host(
        session,
        account_base=_ACCOUNT_EU,
        username=username,
        password=password,
        otp_code=otp_code,
        country_code=country_code,
        region=region,
        time_zone=time_zone,
    )
