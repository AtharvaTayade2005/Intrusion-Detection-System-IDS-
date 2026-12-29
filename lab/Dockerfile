FROM python:3.14-slim
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt
# Give Python alone the raw-socket right, so the container need not run as root.
RUN apt-get update \
 && apt-get install -y --no-install-recommends libcap2-bin \
 && setcap cap_net_raw+ep "$(readlink -f "$(command -v python3)")" \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
USER 1000:1000
