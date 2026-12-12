# Olympus Incident Responder | container image
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 OIR_CASES=/cases OIR_HOST=0.0.0.0 OIR_PORT=8484
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
    && curl -sL https://aka.ms/InstallAzureCLIDeb | bash \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY . /app
RUN pip install --no-cache-dir ".[ir,azure]" && useradd -m oir && mkdir -p /cases && chown oir /cases
USER oir
VOLUME ["/cases"]
EXPOSE 8484
CMD ["oir"]
