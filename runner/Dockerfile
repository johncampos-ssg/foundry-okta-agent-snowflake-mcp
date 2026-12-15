FROM python:3.12-slim
WORKDIR /app
ENV PYTHONUNBUFFERED=1
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY signer.py okta_token.py mcp_check.py foundry_run.py ./
RUN useradd --uid 10001 --no-create-home runner
USER runner
# All settings come from environment variables on the Container Apps Job.
# No keys or secrets are in the image.
ENTRYPOINT ["python", "foundry_run.py"]
