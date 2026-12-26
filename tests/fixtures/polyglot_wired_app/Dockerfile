FROM python:3.12-slim
WORKDIR /app
ENV APP_MODE=dev
COPY requirements.txt .
COPY . .
EXPOSE 8080
CMD ["python", "app.py"]
