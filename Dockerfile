FROM python:3.11-slim

# Keep system dependencies minimal. wkhtmltopdf is not available in some
# slim Debian images, so PDF generation gracefully falls back to HTML.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
    git \
    gcc \
    libffi-dev \
    libssl-dev \
    python3-dev \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

ENV PIPX_HOME=/opt/pipx
ENV PIPX_BIN_DIR=/usr/local/bin
ENV PATH="$PIPX_BIN_DIR:$PATH"

# Sherlock >= 0.16 is required: the pipeline reads its CSV output.
RUN python -m pip install --no-cache-dir --upgrade pip pipx \
    && pipx install "sherlock-project>=0.16"

WORKDIR /app
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY . /app

ENTRYPOINT ["python", "run_pipeline.py"]
