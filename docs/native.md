# Нативная сборка и конфигурация

Собирайте из корня репозитория на целевой ОС и архитектуре. Нужны [Rust stable с Cargo](https://rust-lang.org/tools/install/), системный линкер и C-компилятор. Сервер работает с PostgreSQL или [ScyllaDB](scylla.md). Для сборки используйте Rust 1.94 или новее. Для сборки зависимостей TLS на Windows установите CMake и NASM и добавьте их в PATH. В режиме `--demo` нужны команды `initdb` и `pg_ctl` на PATH, постоянную службу БД запускать не требуется. Для React-демо нужен Node.js 22.12+ с npm. Сервер работает без Node.js, Docker и JVM.

[Cargo](https://doc.rust-lang.org/cargo/commands/cargo-build.html) использует хостовую архитектуру, если настройками пользователя не задан другой target. Посмотрите строку `host` в `rustc -vV`. Linux x86_64, Linux ARM64, Intel Mac, Apple Silicon и Windows x64/ARM64 требуют соответствующего нативного toolchain. Не переносите Linux ELF на macOS или Windows. Для прочих целей сверьтесь с [поддерживаемыми платформами Rust](https://doc.rust-lang.org/rustc/platform-support.html) и доступностью зависимостей. Это серверное приложение для ОС с TCP и файловой системой. Мобильное приложение, браузер и игра работают с ним по HTTPS.

## Подключение существующего кластера ScyllaDB

Соберите тот же бинарник для своей платформы. Пропустите установку PostgreSQL и команды демо. Создайте приватный файл через `--init-config` по примеру своей ОС, заполните общие настройки и перенесите в него [параметры CQL](scylla.md#настройки-процесса). Задайте абсолютный путь к файлу CA в формате PEM. На Windows заключайте путь в одинарные кавычки. При запуске передайте путь к этому файлу конфигурации через `--config`.

## Linux

В Debian/Ubuntu доступны следующие пакеты. Для уже работающего удалённого PostgreSQL достаточно инструментов сборки и клиента. Установка пакета сервера может создать отдельный системный кластер.

```sh
sudo apt-get update
sudo apt-get install -y build-essential ca-certificates curl git postgresql postgresql-client
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
. "$HOME/.cargo/env"
export PATH="$(pg_config --bindir):$PATH"
git clone https://github.com/egorsidorov/easyauthrust.git
cd easyauthrust
rustc -vV
cargo build --locked --release
./target/release/easyauthrust-server --demo
```

Если `pg_config` недоступен, добавьте каталог установленной версии вручную, например `export PATH="/usr/lib/postgresql/17/bin:$PATH"`. В Fedora возьмите `gcc`, `glibc-devel`, `git`, `postgresql` и `postgresql-server` через dnf. Дальше команды Cargo совпадают. Сборку и демо запускайте обычным пользователем. Для VPS с малым объёмом ОЗУ соберите бинарник заранее на отдельной машине с совместимыми CPU и glibc. Сборка требует больше памяти, чем работа сервиса.

### Постоянный конфиг на Linux

```sh
mkdir -p "$HOME/.config/easyauthrust"
chmod 700 "$HOME/.config/easyauthrust"
cfg="$HOME/.config/easyauthrust/server.env"
./target/release/easyauthrust-server --init-config "$cfg"
vi "$cfg"
# После заполнения полей и подготовки БД
./target/release/easyauthrust-server --config "$cfg"
```

Для системной службы создайте пользователя `easyauthrust`, скопируйте бинарник в `/usr/local/bin/easyauthrust-server` и установите заполненный файл в `/etc/easyauthrust/server.env`. Каталог должен быть доступен только владельцу и службе. Подходят права `0750` для каталога и `0640` для файла, владелец root, группа службы. Для ключа Apple используйте отдельный файл с аналогичными правами. Пример для `/etc/systemd/system/easyauthrust.service`

```ini
[Unit]
Description=EasyAuth Rust
After=network-online.target postgresql.service

[Service]
User=easyauthrust
Group=easyauthrust
ExecStart=/usr/local/bin/easyauthrust-server --config /etc/easyauthrust/server.env
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
UMask=0077

[Install]
WantedBy=multi-user.target
```

Выполните `sudo systemctl daemon-reload` и `sudo systemctl enable --now easyauthrust`. Проверяйте `systemctl status easyauthrust`. После изменения файла выполните `sudo systemctl restart easyauthrust`. При `ProtectHome=true` не кладите ключи в домашний каталог для этой службы.

## macOS на Apple Silicon и Intel

Откройте нативный Terminal, установите инструменты через `xcode-select --install` и дождитесь завершения. Для PostgreSQL можно взять [официальный установщик](https://www.postgresql.org/download/macosx/) либо [Homebrew](https://formulae.brew.sh/formula/postgresql@17).

```sh
brew install postgresql@17
export PATH="$(brew --prefix postgresql@17)/bin:$PATH"
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
. "$HOME/.cargo/env"
git clone https://github.com/egorsidorov/easyauthrust.git
cd easyauthrust
rustc -vV
cargo build --locked --release
./target/release/easyauthrust-server --demo
```

Для постоянного режима остановите демо через Ctrl+C. Подготовьте БД по [инструкции](deployment.md). Если выбрали локальную базу Homebrew, запустите её через `brew services start postgresql@17`.

```sh
dir="$HOME/Library/Application Support/easyauthrust"
mkdir -p "$dir"
chmod 700 "$dir"
./target/release/easyauthrust-server --init-config "$dir/server.env"
vi "$dir/server.env"
./target/release/easyauthrust-server --config "$dir/server.env"
```

## Windows с PowerShell

1. Установите [Visual Studio Build Tools с C++ и Windows SDK](https://rust-lang.github.io/rustup/installation/windows-msvc.html), [rustup-init.exe](https://rust-lang.org/tools/install/) с MSVC под архитектуру ОС и Git. Используйте нативный PowerShell. Если на ARM64 нет подходящих локальных PostgreSQL-утилит, рабочий режим может обращаться к внешнему PostgreSQL.
2. Установите [PostgreSQL](https://www.postgresql.org/download/windows/), включая инструменты командной строки. Подставьте реальную версию в PATH. Откройте новое окно PowerShell под обычным пользователем.

```powershell
$env:Path = "C:\Program Files\PostgreSQL\17\bin;$env:Path"
Get-Command initdb, pg_ctl, psql
git clone https://github.com/egorsidorov/easyauthrust.git
Set-Location easyauthrust
rustc -vV
cargo build --locked --release
.\target\release\easyauthrust-server.exe --demo
```

Для рабочего режима после Ctrl+C создайте каталог под пользователем, который запускает процесс. Ограничьте ACL этого каталога этим пользователем и системным администратором перед генерацией ключей. Для Windows можно писать пути в файле как `'C:/ProgramData/EasyAuth/AuthKey.p8'`.

```powershell
$dir = Join-Path $env:LOCALAPPDATA 'easyauthrust'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$cfg = Join-Path $dir 'server.env'
.\target\release\easyauthrust-server.exe --init-config $cfg
notepad.exe $cfg
# После сохранения конфигурации и подготовки БД
.\target\release\easyauthrust-server.exe --config $cfg
```

Для автозапуска можно использовать Планировщик заданий под отдельной учётной записью. Программа — абсолютный путь к exe, аргументы — `--config "C:\ProgramData\EasyAuth\server.env"`. Поместите туда заполненный файл с ограниченным ACL. Служебная учётная запись должна читать его и указанные в нём файлы.

## Один формат настроек для всех систем

[Шаблон](../server/config.example) встроен в бинарник. `--init-config ПУТЬ` создаёт новый файл, генерирует JWT_SECRET, CSRF_SECRET, PROFILE_SECRET и обе соли. Он не перезаписывает существующий файл. Каждый независимый инстанс получает собственный файл. При обновлении сервера сохраните старые секреты своего инстанса. Все изменения применяются после перезапуска.

- `--config ПУТЬ` читает только указанный UTF-8 файл с парами `ИМЯ=значение`. Для пробелов, символов `$` или `#` используйте одинарные кавычки. Повторные ключи запрещены. Переменные процесса приоритетнее файла.
- Без аргументов используются только переменные окружения. Автопоиска `.env` в текущем каталоге нет. Держите конфигурацию за пределами Git.
- Заполните `PUBLIC_ORIGIN` и все `SMTP_*`. Для PostgreSQL укажите `DB_URL`, `DB_USER`, `DB_PASSWORD`. Для ScyllaDB заполните [настройки CQL](scylla.md). Чтобы включить прокси, добавьте `API_UPSTREAM`. Провайдеры перечислите через запятую в `PROVIDERS` и настройте их ключи по [отдельной инструкции](providers.md). Полная [таблица настроек и SQL](deployment.md).
- `--demo` всегда слушает `127.0.0.1:8080`, использует `http://localhost:5173`, отдельный временный PostgreSQL, случайные ключи и SMTP на `127.0.0.1:1025`. Рабочие настройки игнорируются. По Ctrl+C сервер останавливает временную БД и удаляет её каталог. После аварийного завершения проверьте оставшиеся процессы pg_ctl/postgres и временные каталоги `easyauthrust-*`.
- Для локального интерфейса откройте второй терминал в `examples/react`. Выполните `npm ci` и `npm run dev`. Откройте [готовые окна](http://localhost:5173/) и [Fieldbook](http://localhost:5173/?view=field).

## Диагностика

| Проверка | Ожидаемый результат |
| --- | --- |
| `curl -i http://127.0.0.1:8080/oauth/providers` | HTTP 200 и JSON-массив. В PowerShell используйте `curl.exe` |
| `curl -i http://127.0.0.1:8080/session/check` | Без авторизации HTTP 401 |
| Невозможно найти initdb | Проверьте PATH в том же терминале, в котором запускаете демо. Для рабочего режима достаточно сетевого доступа к готовой БД |
| Сервер не стартует | Проверьте порт, формат origin без пути, файл конфигурации, доступ к схеме и права на .p8 |
| Подписанные запросы отклонены | Сверьте системное время, ключи, сессию, Origin, cookie и заголовки CSRF |
| Локальное тестирование | `cargo test --locked --workspace` запускает тесты с PostgreSQL на временных портах. `cargo test --locked --lib` запускает криптографические тесты без PostgreSQL |

Для сборки только библиотеки выполните `cargo build --locked --release -p easyauthrust`. Встраивайте её как Cargo-зависимость по [примеру](integration.md). Файлы rlib зависят от версии компилятора, архитектуры и зависимостей.
