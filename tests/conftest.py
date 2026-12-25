import os

import pytest


def _url(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        pytest.skip(f"{name} is not set (start the database with `make up`)")
    return value


@pytest.fixture
def app_db_url() -> str:
    return _url("RULEPROOF_DATABASE_URL")


@pytest.fixture
def readonly_db_url() -> str:
    return _url("RULEPROOF_READONLY_DATABASE_URL")
