FROM python:3.12-slim AS builder

WORKDIR /build

COPY requirements.txt .

RUN pip wheel --no-cache-dir --wheel-dir=/wheels -r requirements.txt


FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    HOME=/tmp \
    TMPDIR=/tmp

COPY --from=builder /wheels /wheels

RUN pip install --no-index --find-links=/wheels /wheels/* \
    && rm -rf /wheels \
    && groupadd --gid 1000 nexachat \
    && useradd --uid 1000 --gid 1000 --no-create-home --shell /usr/sbin/nologin nexachat \
    && mkdir -p /app/received_files /app/certs /app/logs \
    && chown -R 1000:1000 /app

COPY --chown=1000:1000 app.py index.html logging_config.py ./
COPY --chown=1000:1000 security ./security

RUN chmod -R u=rwX,go=rX /app

USER 1000:1000

EXPOSE 8444

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import socket,ssl; s=socket.create_connection(('127.0.0.1',8444),timeout=3); c=ssl._create_unverified_context().wrap_socket(s,server_hostname='localhost'); c.close()"]

ENTRYPOINT ["python", "app.py"]
