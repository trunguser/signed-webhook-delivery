FROM python:3.14-slim

ARG APP_UID=10001
ARG APP_GID=10001
ARG SOURCE_COMMIT

LABEL org.opencontainers.image.revision="${SOURCE_COMMIT}"

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

RUN groupadd --gid ${APP_GID} app && useradd --uid ${APP_UID} --gid ${APP_GID} --home-dir /nonexistent --shell /usr/sbin/nologin app

WORKDIR /app

COPY --chown=${APP_UID}:${APP_GID} webhook_receiver.py event_identity.py event_store.py retention_policy.py sqlite_schema.py webhook_signature.py ./

RUN mkdir /data && chown ${APP_UID}:${APP_GID} /data

USER ${APP_UID}:${APP_GID}

EXPOSE 8080
VOLUME ["/data"]

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/readyz', timeout=2).read()"]

CMD ["python", "webhook_receiver.py", "--host", "0.0.0.0", "--port", "8080", "--database", "/data/webhook-events.sqlite3"]
