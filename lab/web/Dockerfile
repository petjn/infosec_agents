FROM python:3.13-slim
RUN pip install --no-cache-dir "flask>=3.1,<4"
WORKDIR /app
COPY . .
USER nobody
CMD ["python", "app.py"]
