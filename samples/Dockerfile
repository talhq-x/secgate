FROM python:latest
WORKDIR /app
COPY . .
RUN curl -sSL https://example.com/setup.sh | bash
USER root
CMD ["python", "app.py"]