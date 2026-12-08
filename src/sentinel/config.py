from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="SENTINEL_",
        env_file=".env",
        extra="ignore",
    )

    admin_token: str = Field(default="change-me-before-use", min_length=16)
    database_path: str = "./sentinel.db"
    rate_limit_per_minute: int = Field(default=60, gt=0, le=10_000)


@lru_cache
def get_settings() -> Settings:
    return Settings()
