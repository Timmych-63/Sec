FROM python:3.12-slim

# Generic target image for RedBlue Lab: python3 + node in one image, so both
# the lab (Flask API + Node service) and the miniapp profile can run inside
# isolated containers. Build: docker build -f docker/target.Dockerfile -t redblue-target:latest .

RUN apt-get update \
    && apt-get install -y --no-install-recommends nodejs npm \
    && rm -rf /var/lib/apt/lists/*

RUN python3 -m pip install --no-cache-dir "flask>=3.0"

RUN useradd -m -u 1000 runner

WORKDIR /app
EXPOSE 5050 5051 5055

# Services run as an unprivileged user (files arrive via the bind mount; the
# image itself carries no target code).
USER runner

CMD ["sleep", "infinity"]
