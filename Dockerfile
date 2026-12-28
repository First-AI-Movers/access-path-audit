FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml LICENSE NOTICE README.md ./
COPY src ./src

RUN pip install --no-cache-dir . \
    && useradd --create-home --shell /usr/sbin/nologin auditor

USER auditor
ENTRYPOINT ["access-path-audit"]
CMD ["--help"]
