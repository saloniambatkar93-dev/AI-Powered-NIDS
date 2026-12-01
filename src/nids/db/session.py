from functools import lru_cache
from typing import Optional

from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from nids.config import get_settings
from .models import Base


@lru_cache(maxsize=16)
def get_engine(url: str):
    args = {"check_same_thread": False} if url.startswith("sqlite") else {}
    engine = create_engine(url, connect_args=args, future=True)
    Base.metadata.create_all(engine)
    return engine


def get_session(url: Optional[str] = None) -> Session:
    return Session(get_engine(url or get_settings().database_url), expire_on_commit=False)
