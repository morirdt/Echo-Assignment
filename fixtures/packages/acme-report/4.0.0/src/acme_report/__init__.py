from acme_pathsafe import join_within


def report_path(root: str, name: str) -> str:
    return join_within(root, name + ".txt")
