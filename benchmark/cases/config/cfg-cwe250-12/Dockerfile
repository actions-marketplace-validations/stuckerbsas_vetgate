FROM python:3.12-slim
WORKDIR /srv
COPY . .
RUN pip install --no-cache-dir -r requirements.txt && useradd -u 10001 svc
USER 10001
CMD ["python", "app.py"]
