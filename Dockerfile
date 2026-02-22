# RxShield - Secure Digital Prescription System
# Author: Pawan Kumar Sah (https://github.com/Pawansah584)
# License: MIT
# ================================================
# Goal: Clean, reproducible execution for testing and demonstration.

FROM python:3.11-slim-bullseye

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

# System deps (minimal)
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
 && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

# Copy project
COPY . /app

# Create runtime folders (safe defaults)
RUN mkdir -p data certs vault prescriptions docs

# Create a dedicated non-root user for runtime and ensure directory ownership
RUN groupadd -r rxshield \
    && useradd --no-log-init -r -g rxshield -m -d /home/rxshield -s /usr/sbin/nologin rxshield \
    && mkdir -p /home/rxshield/.local \
    && chown -R rxshield:rxshield /app /home/rxshield /app/data /app/certs /app/vault /app/prescriptions

# Default: show CLI help (user can override command in docker-compose)
USER rxshield

CMD ["python", "main.py", "--help"]
