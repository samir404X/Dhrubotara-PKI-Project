import pytest

@pytest.fixture
def client():
    from app.service import create_app
    app = create_app()
    app.config.update(TESTING=True)
    return app.test_client()
