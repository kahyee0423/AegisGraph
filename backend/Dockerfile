FROM python:3.13-slim

WORKDIR /app

COPY pyproject.toml ./
COPY aegisgraph ./aegisgraph

RUN pip install --no-cache-dir ".[api]"

EXPOSE 8080

CMD ["uvicorn", "aegisgraph.api:app", "--host", "0.0.0.0", "--port", "8080"]
