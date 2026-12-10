FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

RUN groupadd --gid 1000 nexachat && \
    useradd --uid 1000 --gid 1000 --no-create-home --shell /usr/sbin/nologin nexachat

RUN chown 1000:1000 /app
COPY --chown=1000:1000 app.py index.html ./

USER 1000:1000

EXPOSE 8443

CMD ["python", "app.py"]
