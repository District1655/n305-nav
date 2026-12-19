FROM python:3.11-alpine

RUN apk add --no-cache tzdata \
    && pip install --no-cache-dir --break-system-packages flask psutil

WORKDIR /app
COPY app.py /app/app.py
COPY services.json /app/services.json
COPY static/ /app/static/

ENV TZ=Asia/Shanghai
EXPOSE 80
CMD ["python", "/app/app.py"]
