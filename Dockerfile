FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    tesseract-ocr \
    libgl1 \
    curl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements_web.txt requirements_train.txt ./
RUN pip install --no-cache-dir -r requirements_web.txt -r requirements_train.txt

COPY . .

ENV HOST=0.0.0.0
ENV PORT=5000
ENV FLASK_DEBUG=0
ENV SECUREMAIL_DB_PATH=/data/securemail.db

RUN mkdir -p /data

EXPOSE 5000

CMD ["gunicorn", "wsgi:application", "--workers", "2", "--threads", "4", "--timeout", "120", "--bind", "0.0.0.0:5000"]
