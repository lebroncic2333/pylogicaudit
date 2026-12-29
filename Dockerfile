FROM python:3.11-slim

LABEL maintainer="lebroncic2333 <yexianglun0731@gmail.com>"
LABEL description="PyLogicAudit: Neuro-Symbolic Python Formal Verification MCP Engine & Web Workbench"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYLOGICAUDIT_DB_PATH=/app/.pylogicaudit_cache/pylogicaudit.db

WORKDIR /app

# Install system Git (for `git cat-file -p` plumbing mining) and Graphviz (`dot` renderer)
ARG DEBIAN_MIRROR=
RUN if [ -n "${DEBIAN_MIRROR}" ] && [ -f /etc/apt/sources.list.d/debian.sources ]; then \
      sed -i "s|http://deb.debian.org|${DEBIAN_MIRROR}|g; s|https://deb.debian.org|${DEBIAN_MIRROR}|g" /etc/apt/sources.list.d/debian.sources; \
    fi && \
    apt-get update && \
    apt-get install -y --no-install-recommends git graphviz && \
    rm -rf /var/lib/apt/lists/*

ARG PIP_INDEX_URL=https://pypi.org/simple
COPY requirements.txt .
RUN pip install --no-cache-dir -i ${PIP_INDEX_URL} -r requirements.txt

COPY engine/ ./engine/
COPY app/ ./app/
COPY mcp_server/ ./mcp_server/
COPY benchmarks/ ./benchmarks/
COPY examples/ ./examples/
COPY cli.py pyproject.toml README.md VERSION LICENSE ./

RUN mkdir -p /app/.pylogicaudit_cache /app/outputs && chmod -R 777 /app/.pylogicaudit_cache /app/outputs

EXPOSE 8000 7860

# Honors dynamic $PORT injected by Render / Railway / Zeabur / Cloud Run / HF Spaces (defaults to 8000)
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
