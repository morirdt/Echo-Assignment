from acme_urlparse import split


def get(url: str) -> str:
    scheme, host = split(url)
    return f"GET {host} over {scheme}"
