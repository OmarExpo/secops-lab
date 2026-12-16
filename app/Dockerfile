FROM python:3.13-slim
WORKDIR /srv
COPY app/requirements.txt app/requirements.txt
RUN pip install --no-cache-dir -r app/requirements.txt
COPY app/ app/
CMD ["sh", "-c", "cd app && python -c 'import app; app.init_db()' && flask --app app run --host 0.0.0.0 --port 5000"]
