FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates && rm -rf /var/lib/apt/lists/*
ADD https://github.com/pufferffish/wireproxy/releases/download/v1.0.9/wireproxy_linux_amd64.tar.gz /tmp/wp.tar.gz
RUN tar -xzf /tmp/wp.tar.gz -C /usr/local/bin/ && chmod +x /usr/local/bin/wireproxy && rm /tmp/wp.tar.gz
ADD https://github.com/ViRb3/wgcf/releases/download/v2.2.30/wgcf_2.2.30_linux_amd64 /usr/local/bin/wgcf
RUN chmod +x /usr/local/bin/wgcf
WORKDIR /app
COPY app.py gateway.py exits.json ./
CMD ["python3", "gateway.py"]
