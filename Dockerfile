FROM python:3.11-slim
WORKDIR /app
ENV PYTHONUNBUFFERED=1
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN pip install --no-cache-dir -e .
EXPOSE 8000 8501
CMD ["uvicorn", "nids.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
