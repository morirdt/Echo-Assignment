from acme_pathsafe import safe_join


def report_path(root: str, name: str) -> str:
    return safe_join(root, name + ".txt")
