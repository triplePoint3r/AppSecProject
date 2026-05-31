from pydantic_settings import BaseSettings
from typing           import List
from functools        import lru_cache


class Settings(BaseSettings):

    
    DATABASE_URL: str

    
    JWT_SECRET                : str
    JWT_ALGORITHM             : str   = "HS256"
    JWT_ACCESS_EXPIRE_MINUTES : int   = 15
    JWT_REFRESH_EXPIRE_DAYS   : int   = 7

    
    AES_KEY: str

    
    SESSION_SECRET: str = "change-this"

    
    SMTP_HOST: str = "smtp.gmail.com"
    SMTP_PORT: int = 587
    SMTP_USER: str = ""
    SMTP_PASS: str = ""

    
    BCRYPT_ROUNDS         : int   = 12
    LOGIN_MAX_ATTEMPTS    : int   = 5
    LOGIN_LOCKOUT_MINUTES : int   = 15
    MFA_AMOUNT_THRESHOLD  : float = 500.0

    
    ALLOWED_ORIGINS : str = "http://localhost:8000"

    
    APP_ENV : str  = "development"
    DEBUG   : bool = True
    PORT    : int  = 5000

    @property
    def origins_list(self) -> List[str]:
        return [o.strip() for o in self.ALLOWED_ORIGINS.split(",") if o.strip()]

    @property
    def is_production(self) -> bool:
        return self.APP_ENV == "production"

    model_config = {
        "env_file"          : ".env",
        "env_file_encoding" : "utf-8",
        "case_sensitive"    : False,
        "extra"             : "ignore",
    }


@lru_cache()
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
