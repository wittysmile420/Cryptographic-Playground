from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_name: str = "Cryptographic Playground"
    api_prefix: str = ""
    database_url: str = "sqlite:///./crypto_lab.db"
    secret_key: str = "change-me-in-production"
    access_token_expire_minutes: int = 43200
    cors_origins: list[str] = ["http://localhost:5173"]


settings = Settings()
