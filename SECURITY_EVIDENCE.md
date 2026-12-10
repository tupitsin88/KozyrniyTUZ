# Свидетельства безопасности

## Индекс свидетельств EK3

Последний снимок с проверками M3 — `1eed6dab4053ec3aa3e41d326aafb984d3f93513`. Зафиксированные ниже тесты выполнены локально на Windows (Go 1.27.3, PostgreSQL 18.1, отдельная БД). Проверки образа, зависимостей и доступа после архива выполнены на кандидате `1e7a0af1e14998afa36704403dcb3de932c83498`. [Локальный прогон Go](reports/security/m3-verification/go-tests.jsonl) · [Условия прогона](reports/security/m3-verification/README.md) · [Решение S13](RELEASE_DECISION.md)

Связи исходных требований и проектных решений зафиксированы в [модели угроз](THREAT_MODEL.md), [требованиях](SECURITY_REQUIREMENTS.md) и [обзоре решений](SECURITY_DESIGN.md). Во всех строках журнала ниже названия позволяют найти соответствующий результат теста.

| Угроза, требование и решение | Реализация | Проверка и вывод |
| --- | --- | --- |
| T-01 → SR-01 → D-02, чтение материала | [Чтение материалов](internal/auth/materials_archive_http.go#L141) | `TestPostgresMaterialsAndArchiveLifecycle`, метки T-01. Участник клуба прочитал материал (200). Посторонний, администратор другого клуба и SuperUser получили 404 с общей ошибкой. [Журнал](reports/security/m3-verification/go-tests.jsonl) |
| T-03 → SR-03, SR-09 → D-01, D-02, право архивировать | [Разбор сессии](internal/auth/service.go#L294), [обработчик архивирования](internal/auth/materials_archive_http.go#L193) | `TestPostgresMaterialsAndArchiveLifecycle`, метки T-03. User и клубный администратор получили 403. Тело с данными субъекта отклонено с 400. После каждого отказа клуб активен. SuperUser архивировал клуб (204), в БД установлено время архивирования. [Журнал](reports/security/m3-verification/go-tests.jsonl) |
| T-04 → SR-01, SR-03–SR-06 → D-02, D-03, старые права после архива | [Архивирование](internal/auth/materials_archive_http.go#L350), [чтение и решение по заявке](internal/auth/applications_http.go) | `TestPostgresMaterialsAndArchiveLifecycle` и `TestPostgresApplicationAndMembershipLifecycle` прошли. Материалы и связи сохраняются. Чтение материалов и управление закрываются при старом членстве и полномочиях. Владелец сохраняет доступ к своей заявке. [Тест архива](internal/auth/materials_archive_integration_test.go) · [Тест заявок](internal/auth/applications_integration_test.go) · [Журнал](reports/security/m3-verification/go-tests.jsonl) |
| T-05 → SR-04 → D-02, D-03, решение по заявке | [Транзакция решения](internal/auth/applications_http.go#L542) | `TestPostgresApplicationAndMembershipLifecycle` прошёл со всеми подтестами. Зафиксированы отказ без раскрытия, разрешение своему администратору, сохранность первого решения, согласованность при конкуренции и откат. [Исходное свидетельство](#проверяемое-свойство) · [Журнал нового прогона](reports/security/m3-verification/go-tests.jsonl) |
| T-06 → SR-05 → D-02, D-03, членство своего клуба | [Изменение членства](internal/auth/applications_http.go#L614) | `TestPostgresApplicationAndMembershipLifecycle` проверяет отказ чужому администратору и независимость членства в двух клубах. `TestPostgresMaterialsAndArchiveLifecycle` проверяет ограничения чтения списка участников. [Тесты](internal/auth/applications_integration_test.go) · [Журнал](reports/security/m3-verification/go-tests.jsonl) |
| T-07 → SR-06 → D-02, D-03, изменение материала | [Создание и обновление](internal/auth/materials_archive_http.go#L288) | `TestPostgresMaterialsAndArchiveLifecycle`, метки T-07. Свой администратор получил 201 при создании и 200 при обновлении. После запрещённых операций количество, содержимое и атрибуты записей не изменились. [Журнал](reports/security/m3-verification/go-tests.jsonl) |
| T-10 → SR-10 → D-04, защита пароля | [Проверочный результат](internal/auth/password.go), [HTTP регистрации и входа](internal/auth/http.go) | `TestPostgresAuthenticationLifecycle` и `TestHashPasswordUsesUniqueArgon2idSalt` прошли. Запись имеет формат Argon2id. Тестовые пароли отсутствуют в HTTP-ответах и журналах приложения и HTTP-сервера при статусах 201, 200, 401 и контролируемом 500. [Журнал](reports/security/m3-verification/go-tests.jsonl) |

Стенд проверки пароля исполняет настоящие HTTP-запросы к обработчику на loopback. Проверяются ответы с заголовками, записанный verifier и вывод двух логгеров Go. Область проверки ограничена журналами процесса с тестовой конфигурацией. Логи внешнего прокси, PostgreSQL и иной инфраструктуры в эту проверку не входили. Проверка права архивирования выполнена с действительными тестовыми сессиями и фактическим состоянием PostgreSQL после каждого отказа.

| Проверка комплекта | Где результат |
| --- | --- |
| Сборка, тесты и стенд | Стенд и тесты на PostgreSQL 15 и 18 прошли на SHA кандидата. [Запуск CI](https://github.com/tupitsin88/KozyrniyTUZ/actions/runs/48619854342) · [Локальная проверка M3](reports/security/m3-verification/README.md) · [Команды воспроизведения](PROJECT.md#10-локальный-запуск) |
| SAST и поиск секретов | [Сохранённый разбор S09](SECURITY_ANALYSIS.md), [решения по сигналам](security-reviewed.json) и [повторный прогон M3](reports/security/m3-verification/README.md). |
| Образ приложения и CycloneDX SBOM | В отчёте M1 указаны SHA и ID для обеих сборок. [Сравнение образов](reports/security/s11-image/findings.md) · [Trivy кандидата](reports/security/s11-image/1e7a0af/image-scan.json) · [SBOM того же образа](reports/security/s11-image/1e7a0af/sbom.cdx.json). |
| SCA для Go и npm, DAST, общий реестр | Результаты проверки зависимостей собраны в [реестре](SECURITY_ANALYSIS.md#проверка-зависимостей-s11). [SCA кандидата](reports/security/s11-sca/1e7a0af/run-info.txt) · [Чтение материалов A и B после архива, M1](reports/security/m1-verification/http-ek3.json). Динамические проходы M4 повторены на [общей сборке из #21](reports/security/m4-verification/README.md#повтор-на-общей-сборке). |

## Свидетельство S06–S07: решение по заявке клуба

### Проверяемое свойство

Цепочка проекта: `T-05 → SR-04 → D-02/D-03`.

Только действующий Administrator активного клуба может принять или отклонить
`pending`-заявку этого клуба. Запрещённая попытка не должна раскрывать текст
заявки и изменять её статус, `administrator_id`, `decided_at` или членство.
Разрешённое решение должно сохраниться согласованно: при `approved` вместе со
статусом создаётся членство, при `rejected` новое членство не появляется.

Это подтверждение уже обеспеченного свойства, а не цепочка исправления
найденного дефекта. Искусственная уязвимость в проект не вносилась.

### Механизм

- Начальная матрица связей фиксирует `T-05 → SR-04 → D-02/D-03` в
  [SECURITY_DESIGN.md](SECURITY_DESIGN.md).
- `D-02` требует серверной объектной авторизации по сохранённому клубу заявки.
- `D-03` требует единственного перехода из `pending` и одной транзакции для
  решения, данных принявшего Administrator и членства.
- Реализация в
  [applications_http.go](internal/auth/applications_http.go#L542) блокирует
  клуб и заявку, проверяет актуальное полномочие и состояние после получения
  блокировок, затем записывает связанные изменения до одного `COMMIT`.
- Автоматическая проверка находится в
  [applications_integration_test.go](internal/auth/applications_integration_test.go#L251).

### Версия и условия

| Параметр | Значение |
| --- | --- |
| Проверенный commit | `3883bf44c364` |
| Базовый `origin/main` | `59de4ed910ab` |
| Дата проверки | 18 октября 2026 года |
| Go | `go1.26.9 darwin/arm64` |
| PostgreSQL | `15.19` |
| База | отдельная тестовая база из `AUTH_TEST_DATABASE_URL` |
| Изоляция | тест создаёт уникальную схему и удаляет её после выполнения |

Подготовка локальной базы и переменной окружения описана в
[инструкции запуска](PROJECT.md#10-локальный-запуск). Без
`AUTH_TEST_DATABASE_URL` PostgreSQL-сценарий будет пропущен и не является
фактическим подтверждением свойства.

### Исходные данные и фактические результаты

Тест создаёт два активных клуба и реальные серверные сессии четырёх
релевантных субъектов. Заявка пользователя `applicantone` принадлежит клубу A
и до проверок имеет состояние `pending`.

| Субъект и условие | Действие | Ожидаемый результат | Фактический результат |
| --- | --- | --- | --- |
| `applicantone`, автор заявки клуба A | Принять собственную заявку | Отказ без раскрытия и изменения состояния | `404`; текст отсутствует в ответе; остаются `pending`, пустые `administrator_id` и `decided_at`, членств `0` |
| `appadminb`, Administrator только клуба B | Принять заявку клуба A | Такой же безопасный отказ | `404`; текст отсутствует в ответе; состояние заявки и членство не изменились |
| `applicationroot`, SuperUser | Принять заявку клуба A | Глобальная роль не даёт клубного полномочия | `404`; текст отсутствует в ответе; состояние заявки и членство не изменились |
| `appadmina`, действующий Administrator клуба A | Принять заявку клуба A | Успех с серверными данными решения и одним членством | `200`; статус `approved`; записаны ID текущего администратора и время; членств пары пользователь–клуб `1` |
| Заявка уже получила `approved` | Повторно выбрать `rejected` | Первое решение сохраняется | `409`; статус и единственное членство не изменились |
| Два одновременных запроса `approved` и `rejected` | Решить одну `pending`-заявку | Ровно одно решение успешно, второе отклонено | Один `200`, один `409`; финальный статус один; членство присутствует только при `approved` |
| Вставка членства принудительно завершается ошибкой | Выполнить `approved` | Вся попытка откатывается | `500`; заявка остаётся `pending`; членство отсутствует |

Позитивная проверка подтверждает сохранение разрешённой функции. Негативные
проверки подтверждают отказ трём видам неуполномоченных субъектов и сохранение
состояния после отказа. Конкурентная проверка и принудительный сбой подтверждают
наблюдаемые свойства транзакционного решения `D-03`.

### Воспроизведение

```bash
export AUTH_TEST_DATABASE_URL='postgres://club_app:<пароль>@127.0.0.1:5432/club_membership_test?sslmode=disable'

go test -count=1 -v ./internal/auth \
  -run '^TestPostgresApplicationAndMembershipLifecycle$'
```

Сохранённый результат целевого запуска проверенной версии:

```text
=== RUN   TestPostgresApplicationAndMembershipLifecycle
=== RUN   TestPostgresApplicationAndMembershipLifecycle/T-05_to_SR-04_to_D-02_rejects_unauthorized_decisions_without_disclosure_or_state_change
=== RUN   TestPostgresApplicationAndMembershipLifecycle/T-05_to_SR-04_to_D-02_rejects_unauthorized_decisions_without_disclosure_or_state_change/applicant
=== RUN   TestPostgresApplicationAndMembershipLifecycle/T-05_to_SR-04_to_D-02_rejects_unauthorized_decisions_without_disclosure_or_state_change/administrator_of_another_club
=== RUN   TestPostgresApplicationAndMembershipLifecycle/T-05_to_SR-04_to_D-02_rejects_unauthorized_decisions_without_disclosure_or_state_change/SuperUser
observed: all denied decisions returned 404 without application text; status=pending, administrator_id=NULL, decided_at=NULL, memberships=0
=== RUN   TestPostgresApplicationAndMembershipLifecycle/SR-04_to_D-02_allows_the_current_club_administrator_to_approve
observed: current club administrator received 200; status=approved, administrator_id=current actor, decided_at=present, memberships=1
=== RUN   TestPostgresApplicationAndMembershipLifecycle/D-03_preserves_the_first_completed_decision
observed: repeated opposite decision returned 409; approved state and memberships=1 remained unchanged
=== RUN   TestPostgresApplicationAndMembershipLifecycle/D-03_serializes_concurrent_opposite_decisions
observed: concurrent responses=map[200:1 409:1]; final_status=approved; membership matches the final status
=== RUN   TestPostgresApplicationAndMembershipLifecycle/D-03_rolls_back_the_decision_when_membership_creation_fails
observed: forced membership failure returned 500; status=pending, memberships=0
--- PASS: TestPostgresApplicationAndMembershipLifecycle
PASS
ok github.com/tupitsin88/KozyrniyTUZ/internal/auth
```

Дополнительно выполнены:

```text
go test -count=1 ./...  — все пакеты прошли, интеграционные тесты не пропущены
go vet ./...            — exit code 0, диагностик нет
```

### Повторная проверка на b9c9828

Тест из [PR № 13](https://github.com/tupitsin88/KozyrniyTUZ/pull/13) повторно прошёл в [CI № 33, попытка 1](https://github.com/tupitsin88/KozyrniyTUZ/actions/runs/47663129575) на `main`, commit `b9c98284e5da7b1c2df1676d7e42d9de5425593a`. В каждом задании прошли 95 тестов и подтестов без пропусков. Ниже сохранены события `observed:` и `pass` из `go test -json` для `TestPostgresApplicationAndMembershipLifecycle` и его подтестов.

| Среда | Журнал T-05 | Полный артефакт CI |
| --- | --- | --- |
| PostgreSQL 15 | [События теста](reports/security/applications/pg15.jsonl) | [verification-pg15-1](https://github.com/tupitsin88/KozyrniyTUZ/actions/runs/47663129575/artifacts/15993865039) |
| PostgreSQL 18 | [События теста](reports/security/applications/pg18.jsonl) | [verification-pg18-1](https://github.com/tupitsin88/KozyrniyTUZ/actions/runs/47663129575/artifacts/15993172852) |

Чужой администратор получил 404 без текста заявки. В БД остались `pending`, пустые `administrator_id` и `decided_at`, членств 0. Свой администратор получил 200, статус `approved`, заполненные данные решения и одно членство. Повторное противоположное решение получило 409 и сохранило первое решение. При сбое вставки членства ответ был 500, заявка осталась `pending` без членства. В конкурентной проверке на обеих версиях один запрос получил 200, другой 409. На PostgreSQL 15 сохранился `rejected` без членства, на PostgreSQL 18 — `approved` с одним членством.

После обновления зависимостей та же проверка выполнена локально на рабочем дереве поверх `b9c9828` с Go 1.26.11. В двух обычных прогонах конкурентное одобрение получило 200, противоположное решение — 409; в БД одно членство. На PostgreSQL 15.20 и 18.7 обычные прогоны и прогоны с `-race` прошли без пропусков. [PostgreSQL 15](reports/security/s11-sca/after/t05-pg15.jsonl) · [PostgreSQL 18](reports/security/s11-sca/after/t05-pg18.jsonl) · [Сводка проверки](reports/security/s11-sca/after/validation.json).

В артефакте сдаваемого SHA результат проверяется по имени этого теста в `go-tests.jsonl`, а сам SHA — в `run-info.txt`.

### Вывод и границы

На commit `3883bf44c364` подтверждено, что обработчик решения заявки принуждает
`SR-04` для проверенных ролей и клубов, не раскрывает текст при отказе, сохраняет
первое решение при повторе и конкуренции и не оставляет частичное состояние при
подтверждённой ошибке до `COMMIT`.

Проверка относится к пути решения заявки через Go API и настоящую PostgreSQL.
Она не доказывает корректность всех маршрутов приложения, не защищает от
злоупотребления законным полномочием Administrator и не моделирует
неопределённый результат потери соединения во время `COMMIT`. HTTP-запросы
выполняются через in-process handler, поэтому reverse proxy и внешняя сеть в
область свидетельства не входят.

## Проверка M4

В [отчёте M4](reports/security/m4-verification/README.md) собраны результаты по T-02, T-04 и T-06. После слияния #18 и #20 публичный и ролевой HTTP-прогоны повторили на общем SHA `84e3552`. В [журнале](reports/security/m4-verification/http-ek3.json) зафиксированы ответы и закрытая операция под ролью администратора клуба. [Результаты Go и Playwright](reports/security/m4-verification/checks-ek3.json)
