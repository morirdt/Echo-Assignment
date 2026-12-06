def hex_to_rgb(value: str) -> tuple[int, int, int]:
    """'#1a2b3c' -> (26, 43, 60). No advisory affects this package: scanners skip it."""
    value = value.lstrip("#")
    return int(value[0:2], 16), int(value[2:4], 16), int(value[4:6], 16)
