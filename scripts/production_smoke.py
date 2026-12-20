#!/usr/bin/env python3
"""Runtime checks for the production same-domain VeSync 2FA layer."""

from __future__ import annotations

import asyncio
import importlib
import json
from pathlib import Path
import sys
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


async def check_login(mfa, country, hosts, expired=False):
    """Check regional routing and a rejected final exchange without live credentials."""
    session = MagicMock()
    responses = []
    for code, result in [
        (-11257129, {"bizToken": "challenge-example"}),
        (0, {"authorizeCode": "authorization-example"}),
        (-11265129, {})
        if expired
        else (0, {"token": "example", "accountID": "example"}),
    ]:
        response = MagicMock()
        response.__aenter__.return_value.status = 200
        response.__aenter__.return_value.json = AsyncMock(
            return_value={"code": code, "result": result}
        )
        responses.append(response)
    session.post.side_effect = responses
    try:
        credentials = await mfa.async_login_with_otp(
            session,
            username="test@example.invalid",
            password="example",
            otp_code="012345",
            country_code=country,
            time_zone="Europe/Budapest",
        )
    except mfa.MFAStageError as exc:
        assert expired and exc.translation_key == "authorization_expired"
    else:
        assert not expired and credentials.country_code == country.upper()
    calls = session.post.call_args_list
    assert [call.args[0].split("/")[2] for call in calls] == hosts
    assert all(call.kwargs["allow_redirects"] is False for call in calls)
    bodies = [call.kwargs["json"] for call in calls]
    assert len({body.get("context", body)["terminalId"] for body in bodies}) == 1
    assert "password" not in str(bodies[1:])
    if country.upper() in ("HU", "JP"):
        assert "context" not in bodies[0] and bodies[1]["method"] == "authBy2fa"
        assert not {"email", "authProtocolType"}.intersection(bodies[1])
    if country.upper() == "HU":
        assert all(body["userCountryCode"] == "HU" for body in bodies)


def main() -> None:
    integration = importlib.import_module("custom_components.vesync")
    flow_module = importlib.import_module("custom_components.vesync.config_flow")
    mfa = importlib.import_module("custom_components.vesync.mfa")
    importlib.import_module("custom_components.vesync.coordinator")

    # Fail when a new Core platform (such as 2026.11 button) has no proxy.
    # This checks actual imported objects as well as file presence.
    for platform in integration.PLATFORMS:
        platform_name = platform.value
        proxy = importlib.import_module(f"custom_components.vesync.{platform_name}")
        core = importlib.import_module(
            f"homeassistant.components.vesync.{platform_name}"
        )
        assert proxy.async_setup_entry is core.async_setup_entry
    importlib.import_module("custom_components.vesync.diagnostics")

    manifest = json.loads(
        (ROOT / "custom_components" / "vesync" / "manifest.json").read_text()
    )
    assert manifest["domain"] == "vesync"
    assert manifest["version"] == "1.0.3b3"
    labels = json.loads(
        (ROOT / "custom_components/vesync/translations/en.json").read_text()
    )["config"]
    for step in ("user", "reauth_confirm"):
        fields = labels["step"][step]["data"]
        assert fields["username"] == "Email address"
        assert fields["password"] == "Password"
    assert "[%key:" not in json.dumps(labels)
    for stage in ("challenge", "verification", "exchange"):
        try:
            mfa._raise_auth_error(
                200, {"msg": "expired", "code": -11265129}, stage=stage
            )
        except mfa.MFAStageError as exc:
            assert exc.translation_key == (
                "authorization_expired" if stage == "exchange" else f"{stage}_failed"
            )
            assert exc.translation_key in labels["error"]
        else:
            raise AssertionError("Expected a stage-specific sign-in failure")
    try:
        mfa._raise_auth_error(200, {"code": -11231129}, stage="verification")
    except mfa.MFAInvalidCode:
        assert labels["error"]["invalid_otp"] != labels["error"]["otp_rejected"]
    else:
        raise AssertionError("Expected a rejected authenticator code")
    eu, us = "smartapi.vesync.eu", "smartapi.vesync.com"
    web = ["accountapi.vesync.com"] * 2
    for country, hosts in (
        ("hu", [eu] * 3),
        ("JP", [us] * 3),
        ("DE", web + [eu]),
        ("US", web + [us]),
    ):
        for expired in (False, True):
            asyncio.run(check_login(mfa, country, hosts, expired))
    print("Regional login and expiry handling: OK")
    assert integration.PLATFORMS
    assert mfa.region_for_country("HU") == "EU"
    assert mfa.region_for_country("US") == "US"
    assert mfa.is_mfa_required_error(
        Exception("user login requires 2fa authentication")
    )
    assert mfa.is_mfa_required_error(Exception("Authenticator code required"))

    flow = flow_module.VeSyncFlowHandler()
    flow.hass = SimpleNamespace(config=SimpleNamespace(country="HU"))
    # Validate the actual schemas, without relying on the former frontend
    # schema-serializer dependency removed from current Home Assistant Core.
    user_data = flow_module.DATA_SCHEMA(
        {"username": "test@example.invalid", "password": "dummy-secret"}
    )
    mfa_data = flow._mfa_schema()({"otp_code": "123456", "country_code": "HU"})
    assert set(user_data) == {"username", "password"}
    assert set(mfa_data) == {"otp_code", "country_code"}

    current = SimpleNamespace(unique_id="12345", data={"username": "same@example.com"})
    assert flow._same_reauth_account(
        current, username="same@example.com", account_id="12345"
    )
    stored_session = SimpleNamespace(
        unique_id="legacy-value",
        data={"username": "old@example.com", "account_id": "67890"},
    )
    assert flow._same_reauth_account(
        stored_session, username="old@example.com", account_id="67890"
    )
    legacy_username = SimpleNamespace(
        unique_id="legacy-value", data={"username": "User@Example.com"}
    )
    assert flow._same_reauth_account(
        legacy_username, username=" user@example.com ", account_id="99999"
    )
    different = SimpleNamespace(
        unique_id="legacy-value", data={"username": "other@example.com"}
    )
    assert not flow._same_reauth_account(
        different, username="user@example.com", account_id="99999"
    )

    print("Production VeSync override import: OK")
    print("Core platform proxy imports: OK")
    print("MFA region/error helpers: OK")
    print("User and MFA form input schemas: OK")
    print("Legacy reauth identity compatibility: OK")


if __name__ == "__main__":
    main()
