FROM python:3.12-slim

WORKDIR /app
COPY services/ ./services/

ENV PYTHONUNBUFFERED=1
