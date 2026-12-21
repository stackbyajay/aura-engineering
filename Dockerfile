FROM python:3.12-slim
WORKDIR /app
COPY . .
ENV PYTHONPATH=/app/src
CMD ["python3","-m","aura","doctor"]
