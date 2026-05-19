FROM python:3.12-slim

LABEL maintainer="DigitalEmployee Team"
LABEL description="DigitalEmployee — General-purpose AI agent platform"

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    git \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY . .

# Expose API port
EXPOSE 8000

# Default command: start the API server
CMD ["python", "main.py", "api", "--host", "0.0.0.0", "--port", "8000"]
