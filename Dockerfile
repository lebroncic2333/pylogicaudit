FROM python:3.11-slim

LABEL maintainer="lebroncic2333 <yexianglun0731@gmail.com>"
LABEL description="VeriPy-Shield: Neuro-Symbolic Automated Bug Hunter & Formal Hardening Platform"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    VERIPY_DB_PATH=/app/.veripy_cache/veripy_shield.db

WORKDIR /app

# Install system Git (for `git cat-file -p` plumbing mining) and Graphviz (`dot` renderer)
RUN apt-get update && \
    apt-get install -y --no-install-recommends git graphviz && \
    rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY engine/ ./engine/
COPY app/ ./app/
COPY benchmarks/ ./benchmarks/
COPY examples/ ./examples/
COPY cli.py README.md VERSION LICENSE ./

RUN mkdir -p /app/.veripy_cache /app/outputs && chmod -R 777 /app/.veripy_cache /app/outputs

EXPOSE 8000 7860

# Honors dynamic $PORT injected by Render / Railway / Zeabur / Cloud Run / HF Spaces (defaults to 8000)
CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
