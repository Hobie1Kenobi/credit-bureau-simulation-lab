from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    lab_mode: str = "baseline"
    database_url: str = "sqlite:///./lab.db"
    jwt_secret: str = "lab-local-only-demo-secret"
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 480
    jwt_expire_minutes_hardened: int = 15
    jwt_key_dir: str = "certs"
    jwt_kid: str = "lab-rs256-1"
    mtls_proxy_token: str = "lab-mtls-edge"
    seed_consumer_count: int = 220
    cors_origins: str = "http://127.0.0.1:8080,http://localhost:8080,http://127.0.0.1:8000,https://127.0.0.1:8443"
    rate_limit_login_per_minute: int = 20
    rate_limit_api_per_minute: int = 600
    rate_limit_actor_per_minute: int = 600
    pagination_default_page_size: int = 25
    pagination_max_page_size: int = 50

    @property
    def hardened(self) -> bool:
        return self.lab_mode.strip().lower() == "hardened"

    @property
    def cors_origin_list(self) -> list[str]:
        return [item.strip() for item in self.cors_origins.split(",") if item.strip()]

    @property
    def token_ttl_minutes(self) -> int:
        return self.jwt_expire_minutes_hardened if self.hardened else self.jwt_expire_minutes

    @property
    def jwt_decode_algorithms(self) -> list[str]:
        if self.hardened:
            return ["HS256"]
        return ["HS256", "HS384", "HS512"]


@lru_cache
def get_settings() -> Settings:
    return Settings()
