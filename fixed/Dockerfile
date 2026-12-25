# Виправлена версія -- підтримувана платформа (Python 3, не EOL),
# непривілейований користувач процесу (на відміну від baseline, де
# застосунок під час аудиту виконувався від root -- саме так було
# підтверджено RCE у V3 як "uid=0(root)").
FROM python:3.13-slim

RUN useradd --create-home --shell /usr/sbin/nologin appuser

WORKDIR /apps

COPY app/requirements.txt /apps/requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY app/ /apps/

RUN mkdir -p /apps/Files && chown -R appuser:appuser /apps

USER appuser

EXPOSE 5050

# SECRET_KEY_HMAC, FLASK_SECRET_KEY, SEED_ADMIN_PASSWORD -- обов'язково
# передаються ззовні (docker-compose --env-file / docker run -e / секрет-
# менеджер оркестратора). Контейнер НЕ стартує без них (RuntimeError).
CMD ["python", "app.py"]
