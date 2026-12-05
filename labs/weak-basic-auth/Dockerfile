# HTTP 基础认证弱口令靶场：admin/admin 保护一个「后台」。
# 用来验证凭据类检测链路（以及日后接的爆破能力）。
FROM python:3.12-alpine

RUN pip install --no-cache-dir --quiet flask

WORKDIR /app
COPY app.py /app/app.py

EXPOSE 8090
CMD ["python", "/app/app.py"]
