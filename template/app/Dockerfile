FROM python:3.12-slim

# Variables
ENV PYTHONUNBUFFERED=1
ENV APP_HOME=/app

# Create a user
RUN useradd -ms /bin/bash appuser

# Create a directory for our app and move inside.
RUN mkdir -p ${APP_HOME}
WORKDIR ${APP_HOME}

# Create the static, media and logs shared volume directories
RUN mkdir -p /vol/app/media
RUN mkdir -p /vol/app/static
RUN mkdir -p /vol/app/logs

# Give ownership of the app dir to the appuser
RUN chown -R appuser:appuser ${APP_HOME}
RUN chown -R appuser:appuser /vol
RUN chmod -R 755 /vol/app

# Install the pinned pip dependencies (docs/conventions.md, "Dependencies").
# No compiler: every pinned package ships a wheel or is pure Python.
COPY ./requirements.txt ./constraints.txt ${APP_HOME}/
# The variable, unlike --no-cache-dir, also reaches the build of sdist packages.
RUN PIP_NO_CACHE_DIR=1 pip install -r requirements.txt -c constraints.txt

# Copy application code
COPY . ${APP_HOME}

# Switch to our user
USER appuser

# Worker count: override GRANIAN_WORKERS in prod.env. Any GRANIAN_* variable
# works unless the command line below sets that flag. Respawn stays off:
# Granian 2.8.10 resets its respawn count on every respawn, so a worker that
# fails at startup would respawn forever.
ENV GRANIAN_WORKERS=2
CMD ["granian", "main:app", "--interface", "asgi", "--host", "0.0.0.0", "--port", "8000", "--loop", "uvloop"]