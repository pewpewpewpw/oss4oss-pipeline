# -*- coding: utf-8 -*-
import os
import sqlite3

from src.paths import DB_PATH, SCHEMA_PATH, ensure_dirs


def get_connection(db_path=None):
    ensure_dirs()
    path = db_path or DB_PATH
    return sqlite3.connect(path)


def init_db(db_path=None):
    """schema.sql 적용."""
    conn = get_connection(db_path)
    with open(SCHEMA_PATH, encoding="utf-8") as f:
        conn.executescript(f.read())
    conn.commit()
    return conn
