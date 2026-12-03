import os


def safe_join(base: str, user_path: str) -> str:
    """Join a user-supplied path onto base."""
    return os.path.join(base, user_path)
