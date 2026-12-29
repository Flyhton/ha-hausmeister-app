FROM python:3.12-alpine

# cloudflared in fester Version, mit geprüfter Prüfsumme
ARG CLOUDFLARED=2026.12.2
RUN set -eu; \
    case "$(apk --print-arch)" in \
      x86_64)  arch=amd64; sum=758796d8fdea3c095a6899865e50a7a80b99d12d63a6e0e881ac14dcb1da51c2 ;; \
      aarch64) arch=arm64; sum=4dcab96c353485a9b7f3919c2762f2875560553469460c821a696b6f16e2d947 ;; \
      *) echo "Nicht unterstützte Architektur"; exit 1 ;; \
    esac; \
    wget -qO /usr/local/bin/cloudflared "https://github.com/cloudflare/cloudflared/releases/download/${CLOUDFLARED}/cloudflared-linux-${arch}"; \
    echo "${sum}  /usr/local/bin/cloudflared" | sha256sum -c -; \
    chmod 755 /usr/local/bin/cloudflared

RUN pip install --no-cache-dir "aiohttp>=3.10,<4"

COPY agent.py /app/agent.py
CMD ["python", "-u", "/app/agent.py"]
