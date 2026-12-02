from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict, NoDecode
from typing import Annotated
from pathlib import Path


class Settings(BaseSettings):
    app_name: str = "NEXUS"
    environment: str = "development"
    secret_key: str = "change-this-development-secret"
    access_token_expire_minutes: int = 60
    database_url: str = "sqlite:///./nexus.db"
    redis_url: str = "redis://localhost:6379/0"
    cors_origins: Annotated[list[str], NoDecode] = ["http://localhost:5173", "http://127.0.0.1:5173"]
    retention_days: int = 90
    autonomous_enabled: bool = False
    rate_limit_mutations_per_minute: int = 60
    rate_limit_auth_per_minute: int = 10
    rate_limit_analysis_per_minute: int = 30
    cleanup_interval_minutes: int = 60
    require_https: bool = False
    secret_key_file: str | None = None
    ml_model_path: str | None = None
    ml_model_enabled: bool = False
    certificate_timeout_seconds: float = Field(default=3.0, gt=0, le=15)
    llm_provider: str = "local"
    llm_api_key: str | None = None
    llm_api_url: str = "https://api.openai.com/v1/chat/completions"
    llm_model: str = "gpt-4o-mini"
    threat_urlhaus_enabled: bool = False
    threat_urlhaus_auth_key: SecretStr | None = None
    threat_phishtank_enabled: bool = False
    threat_phishtank_app_key: SecretStr | None = None
    threat_request_timeout_seconds: float = Field(default=4.0, gt=0, le=30)
    threat_max_retries: int = Field(default=1, ge=0, le=3)
    threat_cache_ttl_seconds: int = Field(default=300, ge=0, le=86400)

    model_config = SettingsConfigDict(env_file=".env", env_prefix="NEXUS_", extra="ignore")

    @field_validator("cors_origins", mode="before")
    @classmethod
    def parse_cors_origins(cls, value):
        if isinstance(value, str):
            return [origin.strip() for origin in value.split(",") if origin.strip()]
        return value

    @field_validator("llm_provider")
    @classmethod
    def validate_llm_provider(cls, value: str) -> str:
        if value not in {"local", "openai_compatible"}:
            raise ValueError("NEXUS_LLM_PROVIDER must be 'local' or 'openai_compatible'")
        return value

    @model_validator(mode="after")
    def validate_environment(self):
        if self.threat_urlhaus_enabled and not (
            self.threat_urlhaus_auth_key
            and self.threat_urlhaus_auth_key.get_secret_value().strip()
        ):
            raise ValueError("NEXUS_THREAT_URLHAUS_AUTH_KEY is required when URLhaus is enabled")
        if self.secret_key_file:
            path = Path(self.secret_key_file)
            if not path.is_file():
                raise ValueError("NEXUS_SECRET_KEY_FILE must reference an existing file")
            self.secret_key = path.read_text(encoding="utf-8").strip()
        if self.environment.lower() == "production":
            if self.secret_key in {"", "change-this-development-secret", "replace-with-a-long-random-value"}:
                raise ValueError("A strong NEXUS_SECRET_KEY is required in production")
            if len(self.secret_key) < 32:
                raise ValueError("NEXUS_SECRET_KEY must contain at least 32 characters")
            if "*" in self.cors_origins:
                raise ValueError("Wildcard CORS origins are prohibited in production")
        return self


settings = Settings()
