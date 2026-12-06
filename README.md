# RelayLab v0.1

Binding и две аутентифицированные allocations. Для запуска нужны Docker Compose v2 и OpenSSL.

```bash
export RELAYLAB_PASSWORD="$(openssl rand -hex 24)"
mkdir -p reports
docker compose up -d turn
docker compose run --rm -T cli
docker compose down
```

Команда `docker compose run --rm -T cli --dry-run` выводит параметры.
