# RelayLab

CLI проверяет TURN по UDP в закрытой сети Compose. Независимые клиенты A и B получают разные relay-адреса, создают двусторонние permissions и возвращают случайный payload через Send/Data Indications. Клиент A сверяет данные побайтово.

## Запуск

Нужны Docker с Compose v2, Bash и OpenSSL. Для локальных unit-тестов и сборки пакета также нужны Python 3.13.5 и Make. Библиотеки Python входят в стандартную поставку.

```bash
export LAB_UID="$(id -u)" LAB_GID="$(id -g)"
export RELAYLAB_PASSWORD="$(openssl rand -hex 24)"
mkdir -p reports
docker compose up -d turn
docker compose run --rm -T cli --profile churn --report /reports/churn.json
docker compose down
unset RELAYLAB_PASSWORD
```

Контейнер coturn 4.6.3 слушает на 172.30.77.2:3478/UDP и выдаёт relay-порты 49160–49179. Compose не публикует порты хоста. При конфликте подсети необходимо согласованно изменить конфигурацию Compose и фиксированный адрес в CLI. Используйте пароль, сгенерированный командой выше. Клиент проверяет realm и long-term MESSAGE-INTEGRITY, а UDP-сокеты принимают датаграммы только от заданного сервера. Создание TURN permission ограничено IP адресом peer на уровне протокола. На уровне приложения адрес назначения дополнительно проверяется по IP и порту.

`make smoke` запускает 2 цикла × 3 echo. `make experiment` выполняет три P1 со стабильной парой, три P2 с пересозданием пары и P3 с управляемой отменой. Отчёты и серверный лог сохраняются в `reports/`. `--rate` ограничивает все исходящие датаграммы общим интервалом, по умолчанию 5/с, максимум 20/с. `--size` принимает 64–512 байт, по умолчанию 256. `--dry-run` выводит проверенные параметры без открытия сокета. Ctrl+C прекращает новые операции и запускает очистку. Учебная политика UDP-повторов использует интервалы 0,5/1/2 с. Клиент сразу закрывает операционную фазу при отмене или истечении 60 с и выделяет до 10 с на удаление каждой открытой пары.

Отчёт хранит результаты каждой пары, подтверждённое удаление, неизвестные исходы, verified/timeout/mismatch/duplicate, RTT и полезную скорость. Серверное подтверждение Refresh(0) учитывается отдельно от закрытия сокета. Для проверки оставшихся ресурсов сравните количество allocations в серверном логе до и после профиля.

## Сборка

```bash
make package
cd dist
sha256sum -c relaylab-v1.0.zip.sha256
unzip relaylab-v1.0.zip -d downloaded
python3 downloaded/relaylab.pyz --help
python3 downloaded/relaylab.pyz --dry-run
```

Пакет содержит готовый Python zipapp. Для реального запуска zipapp нужен Python 3.13.5 и доступ к указанной сети Compose. Для запуска на стенде из распакованного архива перейдите в каталог downloaded, задайте `export RELAYLAB_APP=./relaylab.pyz` и выполните команды Compose из раздела «Запуск». Coturn и Python поставляются отдельными контейнерными образами. GitHub Actions публикует архив с SHA-256 по тегу `v1.0` после успешного smoke-теста.
