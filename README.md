# Vereteno

**Vereteno** — библиотека и CLI-приложение на Rust, реализующее WebSocket-мост (MTProto-прокси) для Telegram. Проект обеспечивает безопасное и стабильное соединение с серверами Telegram через WebSocket с поддержкой различных транспортов и механизмов обхода блокировок.

---

## Содержание

- [Возможности](#возможности)
- [Установка](#установка)
- [Использование](#использование)
- [Конфигурация](#конфигурация)
- [Тестирование](#тестирование)
- [Бенчмарки](#бенчмарки)
- [Лицензия](#лицензия)
- [Вклад](#вклад)

---

## Возможности

| Возможность | Описание |
|---|---|
| **WebSocket-транспорт** | Проксирует MTProto-трафик через WebSocket-соединения |
| **Fake TLS** | Опциональная имитация TLS-рукопожатия для обхода DPI-блокировок |
| **Cloudflare Fallback** | Использование доменов Cloudflare (включая Worker-домены) как резервных точек входа |
| **HTTP/2 Media** | Передача медиа-трафика через HTTP/2 |
| **Пул соединений** | Настраиваемый размер пула для эффективного управления ресурсами |
| **Гибкая конфигурация** | Широкий набор параметров CLI и настроек библиотеки |
| **Асинхронность** | Построен на `tokio` для высокой производительности и масштабируемости |
| **Библиотека и CLI** | Используется как самостоятельное приложение или как зависимость в других проектах |

---

## Установка

### Требования

- Rust `1.85` или новее
- Cargo

### Сборка из исходников

```bash
git clone https://github.com/Buqet/telegram-vereteno.git
cd telegram-vereteno
cargo build --release
```

Готовый бинарный файл появится в `target/release/vereteno`.

### Установка через Cargo

```bash
cargo install --path .
```

---

## Использование

### CLI

Запуск прокси с настройками по умолчанию:

```bash
vereteno
```

Прокси начнёт слушать на `127.0.0.1:1443`. Для просмотра всех доступных флагов:

```bash
vereteno --help
```

#### Параметры командной строки

| Флаг | Описание | По умолчанию |
|---|---|---|
| `--host` | IP-адрес для прослушивания | `127.0.0.1` |
| `--port` | Порт для прослушивания | `1443` |
| `--secret` | 32-символьный hex-секрет для MTProto | генерируется автоматически |
| `--dc-ip` | Переопределение IP для дата-центра (формат `DC:IP`) | — |
| `--buf-kb` | Размер буфера сокета в КиБ (`0`: настройки ОС) | `256` |
| `--pool-size` | Размер пула соединений | `4` |
| `--fake-tls-domain` | Домен для имитации TLS | — |
| `--cfproxy-domain` | Домен Cloudflare для fallback | — |
| `--cfproxy-worker-domain` | Домен Cloudflare Worker для fallback | — |
| `--no-h2` | Отключить HTTP/2 для медиа | включено |
| `--no-cfproxy` | Отключить Cloudflare fallback | включено |
| `--no-secure` | Отключить secure-режим | включено |
| `--proxy-protocol` | Включить PROXY protocol | выключено |
| `--no-tcp-fallback` | Отключить TCP fallback | включено |
| `-v`, `--verbose` | Подробное логирование | выключено |

#### Пример запуска с Fake TLS и Cloudflare

```bash
vereteno \
  --secret <your_secret> \
  --fake-tls-domain example.com \
  --cfproxy-domain cdn.example.com
```

### Использование как библиотеки

Добавьте зависимость в `Cargo.toml`:

```toml
[dependencies]
vereteno = { git = "https://github.com/Buqet/telegram-vereteno" }
```

Пример использования:

```rust
use vereteno::{Config, start};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = Config {
        host: "127.0.0.1".parse()?,
        port: 1443,
        secret: Some("your_32_char_hex_secret".to_string()),
        fake_tls_domain: Some("example.com".to_string()),
        ..Config::default()
    };

    let handle = start(config).await?;
    println!("Прокси запущен на {}", handle.local_addr());

    tokio::signal::ctrl_c().await?;
    handle.stop().await;
    Ok(())
}
```

---

## Конфигурация

Все параметры описаны в структуре `Config`. Значения по умолчанию:

```text
host                = 127.0.0.1
port                = 1443
buffer_kb           = 256
pool_size           = 4
fallback_cloudflare = true
http2_media         = true
secure              = true
tcp_fallback        = true
tcp_fallback_port   = 443
```

Адреса датацентров для TCP-запасного канала задаются полями `dc_fallback_ips` (боевые DC) и `dc_fallback_test_ips` (тестовые DC). Если подключение к адресу не удалось, он временно исключается из попыток: 30 секунд, затем задержка удваивается, вплоть до часа.

> **Примечание.** Секрет (`secret`) должен быть 32-символьной hex-строкой. Если он не указан, значение будет сгенерировано автоматически при запуске.

---

## Тестирование

```bash
cargo test
```

Проект включает тесты для конфигурации, CLI-интерфейса и других компонентов.

---

## Бенчмарки

Проект содержит набор бенчмарков (на базе Criterion) для ключевых операций: конфигурации, ошибок и статистики. Запуск:

```bash
cargo bench
```

Для измерения пропускной способности полного TCP bridge-пути с шифрованием и
backpressure используется отдельный benchmark-тест:

```bash
cargo test --release bridge_tcp_upload_throughput -- --ignored --nocapture
```

Тест передаёт 64 MiB через `bridge_tcp` по in-memory duplex-соединениям,
проверяет расшифрованные данные на стороне DC и печатает скорость в MiB/s и
Mbit/s. Это локальный benchmark ядра без внешней сети и без подключения к
реальному Telegram DC; сетевые результаты зависят от CPU, ОС и MTProto/WebSocket
маршрута.

### Ключевые показатели (release)

| Бенчмарк | v0.1.0 |
|---|---|
| `config/default` | ~261 ns | 
| `config/clone` | ~298 ns | 
| `config/clone_with_secret` | ~339 ns | 
| `config/validate_default` | ~3.2 ns | 
| `config/validate_valid_secret` | ~50 ns | 
| `config/validate_uppercase_secret` | ~51 ns |
| `config/validate_short_secret` | ~2.8 ns |
| `config/validate_invalid_hex` | ~50 ns | 
| `config/validate_zero_buffer` | ~3.4 ns | 
| `config/validate_zero_pool` | ~3.4 ns | 
| `config/debug_redacted` | ~3.8 µs | 
| `errors/config_display` | ~79 ns |
| `errors/config_debug` | ~87 ns | 
| `errors/config_to_error` | ~2.1 ns | 
| `errors/error_display` | ~417 ns | 
| `errors/error_source` | ~9.4 ns | 
| `errors/io_display` | ~191 ns |
| `stats/default` | ~3.5 ns | 
| `stats/copy` | ~12.6 ns | 
| `stats/equality` | ~8.7 ns | 
| `stats/summary_empty` | ~951 ns | 
| `stats/summary_typical` | ~1.65 µs | 
| `stats/summary_large` | ~2.29 µs | 
| `stats/summary_maximum` | ~2.13 µs | 
| `stats/debug` | ~1.41 µs | 
| `stats/byte_counters_available` | ~2.7 ns |

> **Интерпретация.** Валидация конфигурации занимает единицы–десятки наносекунд, что позволяет использовать её в горячем пути без заметных накладных расходов. Клонирование конфигурации и сводная статистика ожидаемо дороже, но остаются в пределах наносекунд/микросекунд. `stats/summary_*` демонстрируют предсказуемое масштабирование при росте объёма данных.

---

## Лицензия

Проект распространяется под лицензией **MIT**.

---

## Вклад

Вклады приветствуются. Открывайте issue для сообщений об ошибках и предложений, а также создавайте pull request для улучшений.
