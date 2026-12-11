from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from repocheck_api.db import Base, build_engine, build_session_factory
from repocheck_api.main import create_app
from repocheck_api.settings import Settings


@pytest.fixture
def client(tmp_path):
    database_url = f"sqlite+pysqlite:///{tmp_path / 'test.db'}"
    engine = build_engine(database_url)
    Base.metadata.create_all(engine)
    settings = Settings(database_url=database_url)
    app = create_app(
        settings,
        engine=engine,
        session_factory=build_session_factory(engine),
    )
    with TestClient(app) as test_client:
        yield test_client
    engine.dispose()


@pytest.fixture
def production_client(tmp_path):
    database_url = f"sqlite+pysqlite:///{tmp_path / 'prod.db'}"
    engine = build_engine(database_url)
    Base.metadata.create_all(engine)
    settings = Settings(environment="production", database_url=database_url)
    app = create_app(
        settings,
        engine=engine,
        session_factory=build_session_factory(engine),
    )
    with TestClient(app) as test_client:
        yield test_client
    engine.dispose()
