# python:3.11-slim. To update: docker pull python:3.11-slim, then copy its new digest here.
FROM python:3.11-slim@sha256:460ebf263e489b10d56154d7e3f4380623a3dbbb28c1c71d49a0a9766864801d

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd --system --no-create-home relay
COPY server.py .

EXPOSE 8080

# Starts as root only to make the mounted /data writable for the relay's own user. No access log:
# it would show when each connection is used.
CMD ["sh", "-c", "mkdir -p /data && chown -R relay: /data && exec setpriv --reuid=relay --regid=relay --init-groups --no-new-privs uvicorn server:app --host 0.0.0.0 --port 8080 --log-level info --no-access-log"]
