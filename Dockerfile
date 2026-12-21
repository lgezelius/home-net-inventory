FROM python:3.14-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends nmap && \
    rm -rf /var/lib/apt/lists/*

# Debian's nmap ships an old MAC-prefix (vendor) list; replace it with nmap's current one.
COPY docker/update_mac_prefixes.py /tmp/
RUN python /tmp/update_mac_prefixes.py && rm /tmp/update_mac_prefixes.py

WORKDIR /app

# Install the exact library versions from the lock file. This layer is cached
# until requirements.txt changes, so code-only rebuilds are fast.
COPY requirements.txt /app/
RUN pip install --no-cache-dir -U pip && pip install --no-cache-dir -r requirements.txt

COPY pyproject.toml /app/
COPY app /app/app
COPY templates /app/templates

# Dependencies are already installed above; don't let pip resolve new ones.
RUN pip install --no-cache-dir --no-deps .

EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
