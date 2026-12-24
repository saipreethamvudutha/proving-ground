from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from .config import settings

engine = create_engine(settings.database_url, pool_pre_ping=True, pool_size=10, max_overflow=35)  # the API has 40 threads and each may hold one connection
Session = sessionmaker(engine, expire_on_commit=False)
