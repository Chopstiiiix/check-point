FROM python:3.13-slim
WORKDIR /app
COPY app.py index.html officers.csv ./
ENV HOST=0.0.0.0 PORT=8000 DB_PATH=/data/checkpoint.db TRUST_PROXY=1
RUN mkdir -p /data
EXPOSE 8000
CMD ["python3", "app.py"]
