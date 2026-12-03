import html


def render(template: str, *, autoescape: bool = True, **context: str) -> str:
    """Render {name} placeholders. 4.x: autoescape is on and keyword-only."""
    if autoescape:
        context = {k: html.escape(str(v)) for k, v in context.items()}
    return template.format(**context)
