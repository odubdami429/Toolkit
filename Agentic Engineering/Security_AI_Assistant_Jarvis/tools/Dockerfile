# jarvis-tools: the MCP server Hermes calls for Jarvis's specialist agents.
FROM python:3.15-slim@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e
RUN useradd --uid 10001 --system --no-create-home --shell /usr/sbin/nologin tools
COPY requirements.lock /app/requirements.lock
RUN pip install --no-cache-dir --no-deps -r /app/requirements.lock && pip check
COPY app/ /app/
COPY specialists/ /app/specialists/
USER 10001
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
ENTRYPOINT ["python", "/app/server.py"]
