import os


def join_within(base: str, user_path: str) -> str:
    """Join a user-supplied path onto base; refuse to escape it. (2.x: renamed from safe_join.)"""
    base_real = os.path.realpath(base)
    target = os.path.realpath(os.path.join(base_real, user_path))
    if os.path.commonpath([base_real, target]) != base_real:
        raise ValueError(f"path escapes base: {user_path!r}")
    return target
