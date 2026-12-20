FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY server/ ./server/
COPY agent/ ./agent/
COPY web/ ./web/
COPY cursor/ ./cursor/
COPY run_server.py reset_db.py main.py ./
RUN mkdir -p /app/data

ENV INTEGRASEC_HOST=0.0.0.0
ENV PORT=9092
ENV INTEGRASEC_PORT=9092
ENV INTEGRASEC_SYSLOG_PORT=5140
ENV INTEGRASEC_DATA_DIR=/app/data

EXPOSE 9092/tcp
EXPOSE 5140/udp

CMD ["python", "run_server.py"]
