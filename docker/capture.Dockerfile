FROM python:3.12-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp
WORKDIR /app
RUN apt-get update \
 && echo 'wireshark-common wireshark-common/install-setuid boolean false' | debconf-set-selections \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends tshark libusb-1.0-0 \
 && rm -rf /var/lib/apt/lists/*
COPY backend/ backend/
RUN mkdir -p /app/data /app/config && chmod 755 /app/data /app/config
# The operator supplies a Linux whsniff binary compatible with this image.
USER 1000:1000
CMD ["python", "backend/capture.py", "--no-sudo", "--channel", "11"]
