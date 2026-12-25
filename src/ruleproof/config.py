from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """환경 변수 `RULEPROOF_*`에서 읽는 설정."""

    model_config = SettingsConfigDict(env_prefix="RULEPROOF_", env_file=".env", extra="ignore")

    # 앱이 쓰는 연결(읽기·쓰기)
    database_url: str | None = None
    # 에이전트의 도구가 쓰는 연결(조회 전용 역할)
    readonly_database_url: str | None = None


def get_settings() -> Settings:
    return Settings()
