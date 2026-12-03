def render(template: str, **context: str) -> str:
    """Render {name} placeholders."""
    return template.format(**context)
