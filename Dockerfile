FROM python:3.12-slim

WORKDIR /app

# Without this, messages such as a rejected service key stay in a buffer and never
# reach "docker compose logs"
ENV PYTHONUNBUFFERED=1

# constraints.txt pins every package to the versions this image was tested with
COPY requirements.txt constraints.txt ./
RUN pip install --no-cache-dir -r requirements.txt -c constraints.txt

# Copy only what the API needs, so nothing else can end up in the image by accident
COPY api_server_xgboost.py inference_api.py control_channel.py xgboost_model.json ./

RUN useradd --no-create-home --shell /usr/sbin/nologin app
USER app

EXPOSE 8000

# Start the AI API
CMD ["uvicorn", "api_server_xgboost:app", "--host", "0.0.0.0", "--port", "8000"]
