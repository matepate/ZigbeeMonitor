FROM python:3.12-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
WORKDIR /app
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends tzdata && rm -rf /var/lib/apt/lists/*
COPY requirements-production.txt .
RUN pip install --no-cache-dir -r requirements-production.txt && pip check
COPY backend/ backend/
# Never copy capture data, private configs or keys into the image.
RUN mkdir -p /app/data /app/config && chmod 755 /app/data /app/config
USER 1000:1000
EXPOSE 8000
CMD ["python", "backend/api.py", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
