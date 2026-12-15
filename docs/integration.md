# Встраивание в приложение

## Разделите адреса

Браузер работает с одним origin. В примере `https://app.example.test` отдаёт HTML, JS и CSS. [Nginx](nginx.conf) или [Vite](../examples/react/vite.config.js) направляет `/auth/**` в EasyAuth, убирая префикс `/auth`. Например, `/auth/authentication` приходит в Axum как `/authentication`. Путь `/api/observations` сохраняется целиком на обоих переходах. Сервер использует `API_UPSTREAM` как фиксированный адрес назначения.

| Что нужно | Какие файлы взять из [src](../examples/react/src) |
| --- | --- |
| Собственный интерфейс на любом фреймворке | `client.js`, ноль зависимостей |
| Собственные React-формы | `client.js`, `useAccount.js`, React |
| Готовые окна | Дополнительно `AuthPanel.jsx`, `panel.css` и `lucide-react` |
| Посмотреть пример кастомизации | `Fieldbook.jsx`, `fieldbook.css`, `lake.svg` |
| Запустить витрину | `main.jsx` и `demo.css` предназначены для самостоятельного демо |

## Встроенная модалка React

Установите пакеты из [package.json](../examples/react/package.json). В клиентском приложении создайте один объект `EasyAuth` на origin. Оставляйте компонент смонтированным, чтобы он обработал возврат из OAuth, даже если окно закрыто.

```jsx
import React, { useEffect, useRef, useState } from 'react'
import { EasyAuth } from './auth/client.js'
import { AuthPanel } from './auth/AuthPanel.jsx'

export const auth = new EasyAuth('/auth')

export function AccountButton() {
  const box = useRef(null)
  const [user, setUser] = useState(null)
  const returning = useRef(new URLSearchParams(location.search).has('ea'))
  useEffect(() => {
    if (returning.current && !box.current.open) box.current.showModal()
  }, [])
  return <>
    <button onClick={() => box.current.showModal()}>
      {user?.nickName ?? 'Войти'}
    </button>
    <dialog ref={box} className="account" aria-label="Аккаунт">
      <button onClick={() => box.current.close()}>Закрыть</button>
      <AuthPanel client={auth} onChange={setUser} />
    </dialog>
  </>
}
```

```css
.account { border: 0; border-radius: 20px; padding: 8px; max-width: 95vw }
.account::backdrop { background: rgb(12 27 23 / 55%) }
.account .ea {
  --ea-accent: #1d5e46;
  --ea-ink: #143427;
  --ea-muted: #52665c;
  --ea-line: #b6c8c0;
  --ea-radius: 8px;
  --ea-surface: #fff;
  box-shadow: none;
}
```

`onChange` получает актуальный профиль или `null`. Обработайте загрузку и сетевую ошибку отдельно. Для полностью своего React-интерфейса вызовите `useAccount(auth, onChange)`. Хук отдаёт `screen`, `user`, `providers`, `busy`, `error`, `notice` и операции. Пример кнопки входа вызывает `account.run(() => account.signIn(login, password))`. В [Fieldbook](../examples/react/src/Fieldbook.jsx) формы входа и профиля принадлежат хосту, а `PanelBody` отвечает за остальные экраны.

## Форма без React

```html
<form id="signin">
  <label>Логин <input required name="login" autocomplete="username"></label>
  <label>Пароль <input required type="password" name="password" autocomplete="current-password"></label>
  <button>Войти</button>
</form>
<p id="message" role="status"></p>
<button id="exit" hidden>Выйти</button>
<script type="module">
  import { EasyAuth } from './client.js'
  const auth = new EasyAuth()
  const form = document.querySelector('#signin')
  const message = document.querySelector('#message')
  const exit = document.querySelector('#exit')
  function render(user) {
    form.hidden = Boolean(user)
    exit.hidden = !user
    message.textContent = user ? user.nickName : 'Войдите в аккаунт'
  }
  form.onsubmit = async event => {
    event.preventDefault()
    const {login, password} = Object.fromEntries(new FormData(form))
    try {
      await auth.login(login, password)
      form.reset()
      render(await auth.profile())
    } catch (e) { message.textContent = e.message }
  }
  exit.onclick = async () => {
    try { await auth.logout(); render(null) }
    catch (e) { message.textContent = e.message }
  }
  try { render(await auth.current()) }
  catch (e) { message.textContent = e.message }
</script>
```

`auth.current()` загружает профиль и CSRF при открытии вкладки. При истёкшем access клиент один раз пробует refresh. При отсутствии сессии возвращается `null`. При недоступном сервере показывайте повтор загрузки. Ник и другие поля профиля выводите как текст.

```js
// Данные берутся из формы. Пароль не записывается в хранилище браузера.
await auth.register({ nickName, email: email || null, language: 'ru' }, { login, password })
const profile = await auth.profile()
await auth.save({ ...profile, nickName: newName })

const rows = await auth.api('/api/observations')
if (!rows.ok) throw new Error('Не удалось получить наблюдения')
const data = await rows.json()
```

`auth.api` возвращает обычный `Response`. Автоматический повтор запросов приложения после 401 ограничен GET и HEAD. При записи обновите сессию, проверьте результат операции и при необходимости используйте поддерживаемый вашим API `Idempotency-Key`. После выхода очищайте локальный профиль и кэш данных, закрывайте соединения. Для нескольких вкладок синхронизируйте факт смены аккаунта через `BroadcastChannel` и запрашивайте профиль заново. Не передавайте туда токены.

## Вход через провайдера

```js
const providers = await auth.providers()
// По нажатию на кнопку одного из providers
const { url } = await auth.start(provider)
location.assign(url)
```

После редиректа на `/?ea=ready` вызовите `finish()` ровно один раз из корневого маршрута. При `ea=error` покажите повтор входа. Удалите параметр из URL через `history.replaceState`. Подтверждение действует пять минут, его нельзя передавать другому пользователю или сохранять на диске.

```js
const { registered, social } = await auth.finish()
if (registered) await auth.loginSocial(social)
else await auth.registerSocial({ nickName: await askForNickname() }, social)
const user = await auth.profile()
```

`askForNickname` здесь означает форму хоста. При привязке провайдера к уже открытому аккаунту сохраните до редиректа только намерение `link`. После возврата заново получите текущий профиль. Подтвердите текущий пароль через `auth.unlock({loginPasswordForm:{login,password}})` и вызовите `auth.link(token, social)`. У пользователя без пароля можно запросить новое подтверждение уже привязанного провайдера, затем `auth.unlock({socialAuthenticationForm:social})` и `auth.addLogin(token, {login,password})`. Провайдер с уже занятым идентификатором не привязывается к другой записи. Сервер не объединяет записи по email.

## Библиотека внутри Axum

Для встраивания из локального checkout добавьте зависимости в Cargo.toml хоста. Замените путь к библиотеке на свой. Для повторяемой сборки зафиксируйте Cargo.lock и ревизию исходников.

```toml
[dependencies]
easyauthrust = { path = "../easyauthrust/library" }
axum = "0.8"
tokio = { version = "1", features = ["full"] }
```

```rust
use axum::{Extension, Router, routing::get};
use easyauthrust::{EasyAuth, Session, Settings};

#[tokio::main]
async fn main() {
    let settings: Settings = std::env::vars().collect();
    let auth = EasyAuth::connect(&settings).await.expect("Check settings and database");
    let private = Router::new().route("/account-id", get(
        |Extension(s): Extension<Session>| async move { s.user_id.to_string() }
    ));
    let router = auth.router().merge(auth.protect(private));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:8080").await.unwrap();
    axum::serve(listener, router).await.unwrap();
}
```

Для [ScyllaDB](scylla.md) используйте тот же `EasyAuth::connect` с `DB_BACKEND=scylla`. В коде, который поддерживает оба хранилища, проверяйте `auth.postgres_pool()`. В режиме CQL он возвращает `None`. Прежний `auth.pool()` предназначен исключительно для PostgreSQL и при вызове в режиме CQL вызовет panic. Метод `close()` закрывает пул PostgreSQL. CQL-сессия освобождается при удалении последней ссылки на приложение, включая маршрутизаторы и фоновые задачи.

Задайте [переменные процесса](deployment.md) перед запуском. В этом примере хост сам читает настройки. Флаг `--config` реализован в [готовом сервере](../server/src/main.rs). Конфигурация Nginx передаст `/auth/account-id` как `/account-id`. Не регистрируйте второй обработчик для `/api/*`, этот путь занимает прокси. Собственные маршруты передавайте в `protect` до слияния роутеров. Отдельно проверяйте права на конкретные записи.

| Метод библиотеки | Применение |
| --- | --- |
| `connect`, `router` | Открыть соединения с выбранным хранилищем и подключить HTTP API |
| `protect`, `verify`, `active` | Фильтр для маршрутов хоста, проверка JWT и проверка пары UUID. При ручном вызове `verify` для записи с cookie обязательно передайте `Some(csrf)` и отклоняйте отсутствие заголовка |
| `subscribe` | Канал событий регистрации, входа, выхода и удаления в одном процессе. Канал ограничен, для надёжной доставки нужен отдельный журнал |
| `public_profile`, `public_profiles`, `avatar_bytes`, `decrypt_profile` | Получение данных в доверенном серверном коде |
| `add_provider` | Регистрация реализации `SocialProvider` до первого клонирования сервиса. Серверный адаптер проверяет код и возвращает стабильный уникальный subject. Не доверяйте ID из браузера |
| `clean_expired` | В PostgreSQL удалить до 1000 просроченных строк. В ScyllaDB очистить просроченные сессии из локального реестра, если он включён. Встроенный хост должен вызывать периодически, как [готовый процесс](../server/src/main.rs). Просроченный доступ отклоняется независимо от очистки |

[Интеграционные тесты](../server/tests/contract.rs) содержат локальный провайдер и примеры обращений к серверу. Синтетический провайдер предназначен только для тестов. При встраивании используйте один экземпляр `EasyAuth` на БД в локальном режиме. Клонирование дескриптора разделяет пул и реестр. Для независимых процессов, работающих с одной БД, задайте `SESSION_MODE=database` во всех них.

## Снимки интерфейса

[Галерея в README](../README.md#окна-авторизации-и-профиля) показывает компоненты из этого репозитория. Чтобы переснять все 14 окон, запустите чистое локальное демо по инструкции в README и [приёмник почты](providers.md#сначала-проверьте-письма-локально) на порту 1025. Оставьте порт 5173 свободным для Vite. В каталоге `examples/react` выполните

```sh
npm ci
npx playwright install chromium
CAPTURE_DOCS=1 npm run test:browser
```

В PowerShell вместо последней команды выполните

```powershell
$env:CAPTURE_DOCS = "1"
try { npm run test:browser } finally { Remove-Item Env:CAPTURE_DOCS }
```

[Тест Playwright](../examples/react/tests/forms.spec.js) заменит PNG в [docs/images](images). Он создаёт временного пользователя с адресом `observer@example.test`, открывает окна на компьютере и при ширине экрана 375 пикселей, затем удаляет аккаунт. Только для снимка кнопок входа тест подставляет список провайдеров. Проверка реальных внешних аккаунтов описана в [руководстве по OAuth](providers.md).
