"""生产安全策略：占位密钥拒绝启动、CORS 来源可收窄。"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from app.config import Settings, enforce_secret_policy, secret_policy_problems


def _cfg(env: str = "production", allow: bool = False,
         jwt: str = "a" * 40, webhook: str = "b" * 40) -> SimpleNamespace:
    return SimpleNamespace(
        is_production=env.strip().lower() == "production",
        allow_weak_secrets=allow,
        jwt_secret=jwt,
        graylog_webhook_secret=webhook,
    )


def test_placeholder_secrets_rejected_in_production():
    assert secret_policy_problems(_cfg(jwt="change-me-jwt-secret")) == ["JWT_SECRET"]
    assert secret_policy_problems(
        _cfg(jwt="change-me-jwt", webhook="change-me-webhook")) == [
            "JWT_SECRET", "GRAYLOG_WEBHOOK_SECRET"]


def test_placeholder_secrets_allowed_in_test_or_with_override():
    assert secret_policy_problems(_cfg(env="test", jwt="change-me-jwt")) == []
    assert secret_policy_problems(_cfg(allow=True, jwt="change-me-jwt")) == []


def test_enforce_raises_with_actionable_hint():
    with pytest.raises(RuntimeError) as exc:
        enforce_secret_policy(_cfg(jwt="change-me-jwt"))
    message = str(exc.value)
    assert "JWT_SECRET" in message
    assert "openssl rand -hex 32" in message
    # 显式豁免后不抛
    enforce_secret_policy(_cfg(allow=True, jwt="change-me-jwt"))


def test_cors_origins_from_env(monkeypatch):
    monkeypatch.setenv("FRONTEND_ORIGIN", " https://soc.example.com , https://ops.example.com ")
    assert Settings.from_env().cors_origins == [
        "https://soc.example.com", "https://ops.example.com"]

    monkeypatch.setenv("FRONTEND_ORIGIN", "")
    assert Settings.from_env().cors_origins == ["*"]

    monkeypatch.setenv("FRONTEND_ORIGIN", "*")
    assert Settings.from_env().cors_origins == ["*"]
