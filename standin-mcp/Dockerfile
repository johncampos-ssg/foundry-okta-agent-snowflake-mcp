FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY server.py .
RUN useradd --uid 10001 --no-create-home mcp
USER mcp
ENV PORT=8000
EXPOSE 8000
CMD ["python", "server.py"]
