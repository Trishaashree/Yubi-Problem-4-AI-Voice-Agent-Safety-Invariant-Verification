FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

WORKDIR /app

COPY pyproject.toml README.md SUBMISSION.md ./
COPY src/ ./src/
COPY tests/ ./tests/

RUN pip install --no-cache-dir --upgrade pip==24.3.1 \
    && pip install --no-cache-dir ".[dev]"

CMD ["sh", "-c", "python -m pytest -q && python -m src.cli"]
