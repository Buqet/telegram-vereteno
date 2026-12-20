# Vereteno

**Vereteno** — библиотека и CLI-приложение на Rust, реализующее WebSocket-мост (MTProto-прокси) для Telegram. Проект обеспечивает безопасное и стабильное соединение с серверами Telegram через WebSocket с поддержкой различных транспортов и механизмов обхода блокировок.

---

## Содержание

- [Возможности](#возможности)
- [Установка](#установка)
- [Использование](#использование)
- [Конфигурация](#конфигурация)
- [Тестирование](#тестирование)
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
| `--buf-kb` | Размер буфера в килобайтах | `256` |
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

## Лицензия

Проект распространяется под лицензией **MIT**.

---

## Вклад

Вклады приветствуются. Открывайте issue для сообщений об ошибках и предложений, а также создавайте pull request для улучшений.
