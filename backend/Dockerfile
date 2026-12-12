FROM python:3.14-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

# 非 root 使用者；/app/data 是預設資料庫位置（PROJECT_ROOT/data），要先建好並交給該使用者
RUN useradd --system --uid 10001 --user-group --home-dir /app --shell /usr/sbin/nologin scamagent \
    && mkdir -p /app/data \
    && chown -R scamagent:scamagent /app

WORKDIR /app

# 先裝依賴再複製程式碼：程式碼改動時不用重裝依賴
COPY requirements.txt ./
RUN pip install -r requirements.txt

COPY scam_agent/ ./scam_agent/

USER scamagent

VOLUME ["/app/data"]
EXPOSE 8080

CMD ["python", "-m", "scam_agent.api"]
