FROM python:3.12-slim-bookworm
ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /opt
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir "aiohttp>=3.9" "httpx>=0.27" "psycopg[binary]>=3.1" "psycopg-pool>=3.2" pyyaml
COPY tapapp/ /opt/tapapp/
COPY iroh-router /usr/local/bin/iroh-router
COPY probe.py /opt/probe.py
COPY start.sh /usr/local/bin/start.sh
RUN chmod +x /usr/local/bin/iroh-router /usr/local/bin/start.sh
EXPOSE 19113
CMD ["/usr/local/bin/start.sh"]
