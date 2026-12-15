# HTTP API

Таблицы используют пути процесса EasyAuth. В браузере добавляйте `/auth` перед каждым путём аккаунта. Исключения составляют `/api/**` и закрытые `/internal/**`. [Клиент](../examples/react/src/client.js) добавляет префикс сам.

Для изменяющих запросов браузера укажите `X-EasyAuth-Request: 1` и корректный Origin. Тело передавайте как JSON, если не указано другое. Для защищённой операции с cookie добавьте `X-EasyAuth-CSRF` из входа, регистрации, refresh или `GET /get_user_details`. Коды 401 и 403 означают отсутствие активной сессии или отклонённое подтверждение. Ошибки ввода могут содержать `message`, числовой `code` и `codeReason` из [таблицы ошибок](../library/src/error.rs). Успешный ответ без данных может иметь пустое тело.

## Начало и завершение сессии

| Метод | Путь | Вход и результат |
| --- | --- | --- |
| POST | `/registration` | `userDetailsForm` и `loginPasswordForm`, HTTP 201 с сессией |
| POST | `/authentication` | `{"login":"observer","password":"<из формы>"}`, HTTP 200 с сессией |
| POST | `/refresh_token` | Без тела с refresh cookie. Небраузерный клиент может передать `{"token":"…"}`. Старая пара отзывается |
| POST | `/logout` | Удаляет запись сессии и очищает cookie. Работает и с истёкшим access при наличии refresh |
| GET | `/session/check` | HTTP 204, в заголовках `X-Auth-User-Id`, `X-Auth-Session-Id` и `X-Auth-Expires-At` в миллисекундах Unix |

Пример регистрации с адресом тестового SMTP-приёмника

```json
{
  "userDetailsForm": {"nickName":"Rowan","language":"en","email":"observer@example.test"},
  "loginPasswordForm": {"login":"observer","password":"<подставьте пароль из формы>"}
}
```

Ник обязателен и уникален. Логин уникален отдельно. Пароль сервера содержит минимум 12 символов и максимум 72 байта UTF-8. Почта необязательна. При входе и регистрации ответ содержит сроки `accessExpiredAt` и `refreshExpiredAt` в миллисекундах Unix. Сами значения находятся в `easyauth_access_token_cookie` и `easyauth_refresh_token_cookie`. Библиотека поддерживает `Authorization: Bearer …` для доверенных клиентов. Сервер не отдаёт access и refresh в открытом JSON.

## OAuth

| Метод | Путь | Что происходит |
| --- | --- | --- |
| GET | `/oauth/providers` | Список разрешённых идентификаторов. По умолчанию пуст |
| POST | `/oauth/start/{provider}` | Одноразовая привязка к браузеру на 10 минут, ответ `{"url":"…"}` |
| GET | `/oauth/callback/{provider}` | Провайдер возвращает `code`, `state` и для VK `device_id`. Сервер проверяет ответ, возвращает 303 на корень своего origin |
| POST | `/oauth/finish` | Однократно в течение 90 секунд после возврата выдаёт `{registered,social}` |
| POST | `/authentication_social` | Тело равно `social` из finish |
| POST | `/registration_social` | `{userDetailsForm,socialAuthenticationForm:social}` |
| POST | `/get_registration_temporary_token` | Для двухэтапной регистрации принимает `social` и возвращает `{token,userInfo}` |
| POST | `/registration_temporary` | `{userDetailsForm,temporaryToken:token}`. По умолчанию 15 минут на заполнение формы |

Объект `social` содержит `name`, `socialMethod` со значением `oauth` и одноразовый `token` на 5 минут. Сервер принимает подтверждение только для того провайдера, который его выпустил. Для новой попытки после использования получите новое подтверждение. Для настройки см. [провайдеры](providers.md).

## Профиль

| Метод | Путь | Данные |
| --- | --- | --- |
| GET | `/get_user_id` | UUID текущего пользователя как текст |
| GET | `/get_user_details` | Профиль с `userId`, `email` и `emailValidated` |
| PUT | `/save_user_details` | Полная замена редактируемых полей. Отправьте актуальный профиль с изменениями |
| PUT | `/save_user_language` | Текст, например `ru`, Content-Type `text/plain` |
| GET | `/get_encrypted_user_details` | Зашифрованный JSON профиля со временем формирования. Расшифровка на сервере через `EasyAuth::decrypt_profile`, совместимо с `Encryptors.delux` по ключу и соли профиля |
| GET | `/get_user_avatar` | Base64 или пустое значение |
| POST | `/upload_user_avatar` | `{"base64Image":"…"}`, до 1 МиБ после декодирования. Показывайте только как растровое изображение |
| DELETE | `/delete_user_avatar` | Удаляет изображение |
| DELETE | `/delete_current_user` | Безвозвратно удаляет аккаунт EasyAuth и связанные данные. Удаление прикладных записей организует хост |

Редактируемые поля — `nickName`, `firstName`, `lastName`, `surName`, `birthday` в формате YYYY-MM-DD, `sex` одним символом и `language`. Смена адреса защищена отдельным подтверждением. В библиотеке доступны `public_profile`, `public_profiles` и `avatar_bytes` для доверенных обработчиков. Сервер закрывает браузерные GET `/get_user_details_by_user_id` и `/get_user_avatar_by_user_id`. Внутренние API совместимы с существующими клиентами, включая значение `easy-spring-auth-internal` в ответе health.

## Почта и восстановление

| Метод | Путь | Данные |
| --- | --- | --- |
| POST | `/send_validate_email_token` | Повторная отправка кода для текущего пользователя |
| POST | `/user_validate_email/{token}` | Однократный код на 30 минут. Требуется сессия владельца. Успех 200, неверный код 400 |
| POST | `/change_email` | `{email,changeCredentialsAccessForm:proof}`. Новый адрес нужно подтвердить |
| POST | `/send_restore_email` | `{"email":"observer@example.test"}`. Принимает запрос и для неизвестного адреса. Письмо отправляется только на подтверждённый |
| POST | `/verify_new_login_password` | `{"token":"…"}`. Возвращает boolean без расходования кода |
| POST | `/restore_login_password` | `{token,login,password}`. Код на 60 минут, после сброса отзываются сессии и требуется новый вход |

## Управление способами входа

Вызовите `POST /get_temporary_change_credentials_token`, передав `proof`. Это объект с `loginPasswordForm:{login,password}` или `socialAuthenticationForm:social`. Подтверждение должно принадлежать текущему пользователю. Вернувшийся `token` действует в этой сессии до 15 минут. После ротации сессии подтвердите способ входа заново.

| Метод | Путь | Тело или ответ |
| --- | --- | --- |
| GET | `/get_credentials_list` | `{loginAndPassword,socialNetworks}` |
| POST | `/change_login` | `{temporaryToken,newLogin}` |
| POST | `/change_password` | `{temporaryToken,newPassword}`, сессии отзываются |
| POST | `/add_login_password` | `{temporaryToken,loginPasswordForm}` |
| DELETE | `/delete_login_password` | `{token}` |
| POST | `/add_social` | `{temporaryToken,socialAuthenticationForm}` |
| DELETE | `/delete_social` | `{temporaryToken,socialName}` |

Последний способ входа удалить нельзя. Для `/change_email` нужен исходный свежий proof.

## Служебное API

Включается отдельно. Используйте `X-EasyAuth-Api-Key` либо HTTP Basic согласно [настройкам](deployment.md). Предоставляйте доступ только доверенным сервисам. Публичный Nginx эти маршруты закрывает.

| Метод | Путь | Назначение |
| --- | --- | --- |
| GET | `/internal/health` | Доступность внутреннего API |
| GET | `/internal/users/{userId}` | Основные поля профиля по UUID |
| POST | `/internal/introspect` | `{token,requireCsrf,csrfToken}`. Входной токен с Bearer или без него. Для записи через cookie передавайте `requireCsrf:true`. Проверяйте `active` до использования `userId`, `sessionId`, `roles` и `expiresAt` |
| POST | `/internal/sessions/active` | `{userId,sessionId}` из доверенного handshake. Проверяет отзыв, блокировку и срок серверной записи. Для WebSocket отдельно ограничьте срок доступа исходным `X-Auth-Expires-At` |
| GET | `/internal/admin/accounts?query=sample&page=0&size=25` | Поиск, страницы с нуля, максимум 100 записей. Фильтрация и пагинация выполняются в PostgreSQL |
| POST | `/internal/admin/accounts/technical` | `{displayName,nickName,login,password,email,language}`. Администратор отвечает за проверку переданного email |
| POST | `/internal/admin/accounts/{userId}/password` | `{password}`. Сбрасывает пароль и отзывает сессии |
| POST | `/internal/admin/accounts/{userId}/ban` | `{reason}`. Блокирует вход и отзывает сессии |
| DELETE | `/internal/admin/accounts/{userId}/ban` | Снимает блокировку. Старые сессии остаются недействительными |

Пример проверки с backend-процесса с ключом из секретного хранилища

```js
const response = await fetch('http://127.0.0.1:8080/internal/sessions/active', {
  method: 'POST',
  headers: {'Content-Type': 'application/json', 'X-EasyAuth-Api-Key': process.env.INTERNAL_API_KEY},
  body: JSON.stringify({userId, sessionId}),
  signal: AbortSignal.timeout(2000)
})
if (!response.ok || await response.json() !== true) throw new Error('Session closed')
```

При сетевой ошибке также прекратите обработку. Служебный ключ разрешает и администрирование. Если нужна только проверка соединений, изолируйте вызов в закрытом сервисе с единственным разрешённым маршрутом.
