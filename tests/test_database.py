from database.init_db import init_database


def test_database_initialization():
    db_path = init_database()
    assert db_path.endswith("database.db")
