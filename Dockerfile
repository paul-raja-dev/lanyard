FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Provide a credential-free alembic.ini inside the image (alembic/env.py reads DATABASE_URL from Settings)
RUN printf "[alembic]\nscript_location = alembic\nprepend_sys_path = .\n" > alembic.ini \
    && chmod +x start.sh

EXPOSE 8000

CMD ["./start.sh"]
