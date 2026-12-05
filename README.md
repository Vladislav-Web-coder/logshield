# LogShield

[![CI](https://github.com/Vladislav-Web-coder/logshield/actions/workflows/ci.yml/badge.svg)](https://github.com/Vladislav-Web-coder/logshield/actions/workflows/ci.yml)
[![PHP](https://img.shields.io/badge/PHP-%3E%3D8.1-8892BF)](https://www.php.net/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green)](LICENSE)

**Программно-аппаратное средство защиты конфиденциальных данных в логах веб-приложений на базе PHP**

PHP-библиотека, перехватывающая записи журналов, обнаруживающая в них конфиденциальные данные (реквизиты карт, ПДн, токены, пароли) и защищающая журнал: маскирование, шифрование AES-256-GCM с аппаратным ускорением AES-NI и доказуемая целостность на основе пер-узловых HMAC-цепочек с якорями во внешнем хранилище. Совместима с чистым PHP, Laravel, Symfony, Yii.

## Проблема

Логи — неучтённый экземпляр персональных данных: пароли, токены, номера карт и паспорта попадают в журналы через сообщения об ошибках, контекст PSR-3 и трассировки стека. Утечка журнала = инцидент по ст. 21 152-ФЗ с уведомлением Роскомнадзора и штрафами по ст. 13.11 КоАП РФ.

## Возможности

| Механизм | Реализация |
|---|---|
| **L1 — сигнатурная детекция** | regex + контрольные суммы: Лун (карты), ИНН, СНИЛС, JWT, API-ключи (sk-, AKIA, ghp_, xoxb-), email, телефоны |
| **L2 — контекстная детекция** | имена полей PSR-3, пары `key=value` в сообщениях, заголовки `Authorization` |
| **L3 — статистическая детекция (opt-in)** | энтропия Шеннона + логистическая регрессия на 5 признаках (~1 мкс на токен) |
| **Действия** | `mask` (частичное/полное), `hash` (псевдоним для сопоставления), `encrypt`, `drop` (CVV — хранить запрещено) |
| **Шифрование** | AES-256-GCM через OpenSSL — аппаратные инструкции AES-NI, ~1 мкс/запись |
| **Целостность** | пер-узловые HMAC-цепочки h(n,i)=HMAC(K_node, h(n,i-1)‖seq‖record) + якоря во внешнем хранилище |
| **Корни доверия** | `KeyBackend`: software (dev), **TPM 2.0/vTPM** (tpm2-tools), **HashiCorp Vault**, **Yandex KMS**, `auto` |
| **Производительность** | двухфазный конвейер: фаза 1 (детекция+маскирование) ~8 мкс в потоке запроса, фаза 2 (AES+HMAC) — фоново |
| **Fail-safe** | бюджет детекции 2 мс (запас ~240×), fail-closed по данным / fail-open по логированию |

## Установка

```bash
composer require logshield/logshield
```

Без composer: подключите автозагрузчик `tests/autoload.php` (PSR-4, `LogShield\ => src/`).

## Быстрый старт

```php
use LogShield\Config;
use LogShield\LogShield;
use LogShield\Log\ShieldLogger;

$shield = new LogShield(
    Config::fromArray([
        'log_file'    => '/var/log/app/shield.log',
        'anchor_file' => '/var/log/app/anchors.json', // или S3/syslog-приёмник
        'node_id'     => 'web-1',        // уникален для узла кластера
        'mode'        => 'async',
        'levels'      => ['signatures', 'context'],
    ]),
    '/var/lib/app/logshield-state'
);

$logger = new ShieldLogger($shield, 'app');
$logger->info('Оплата картой 5500005555555559', ['email' => 'client@example.com']);
// в защищённом журнале: карта → 55************59, email → cl************om
```

## Архитектура

```
Приложение (PHP/Laravel/Symfony/Yii, PSR-3)
        │  ФАЗА 1 (синхронная, бюджет 2 мс)
        ▼
Каскад детекции: L1 сигнатуры → L2 контекст → L3 энтропия/модель
        │  действие: drop > encrypt > mask > hash
        ▼
Буфер (in-memory) ──────────► ФАЗА 2 (асинхронная, батчами)
                              │  AES-256-GCM (AES-NI)
                              │  HMAC-цепочка узла + якорь каждые N записей
                              ▼
                     Защищённый журнал + внешнее хранилище якорей
                              ▲
KeyBackend (envelope encryption): software │ TPM 2.0/vTPM │ Vault │ KMS │ auto
```

### Формат защищённой записи

```json
{"meta":{"node":"web-1","seq":42,"h":"<HMAC цепочки>"},
 "v":1,"alg":"aes-256-gcm","key_id":"sw:ab12cd34",
 "iv":"...","tag":"...","ct":"<base64 шифртекст записи>"}
```

## Интеграция с фреймворками

**Laravel 12.x / 13.x** (Monolog 2/3; PHP >= 8.2 для Laravel 12, >= 8.3 для Laravel 13; совместим и с Laravel 11):
```php
// config/app.php → providers или bootstrap/providers.php (схема одинакова для Laravel 11–13):
LogShield\Integration\Laravel\LogShieldServiceProvider::class,

// config/logging.php:
'channels' => [
    'shield' => [
        'driver' => 'custom',
        'via' => \LogShield\Integration\Laravel\LogShieldServiceProvider::channel(...),
    ],
],
```

**Symfony 8.1 / 8.2** (PHP >= 8.4; `config/packages/logshield.yaml`): зарегистрируйте `LogShieldBundle` в `bundles.php` — сервисы `logshield.log_shield` и обработчик Monolog (тег `monolog.handler`) подключаются автоматически; валидацию конфигурации выполняет `Configuration` (Semantic Config, `symfony/config`; API совместим и с линией 7.x, включая 7.3 LTS).

**Yii 3** (`params.php`, `yiisoft/log`):
```php
\Yii\Yii::getLogger()->setTargets([
    new \LogShield\Integration\Yii\LogShieldTarget($shield),
]);
```

**Yii 2.0.x** (2.0.55; `config/web.php`, `yiisoft/yii2`): с 23.11.2026 Yii 2 получает только исправления безопасности, конец поддержки — 23.11.2027; для новых проектов рекомендуется адаптер Yii 3.
```php
'components' => [
    'log' => [
        'targets' => [[
            'class' => \LogShield\Integration\Yii2\LogShieldTarget::class,
            'shield' => $shield, // LogShield, создаётся в bootstrap
            'levels' => ['error', 'warning', 'info'],
        ]],
    ],
],
```

## Аппаратная часть

### AES-NI (всегда, прозрачно)
AES-256-GCM через OpenSSL исполняется аппаратными инструкциями AES-NI любого современного CPU (включая облачные VM): ~1 мкс на запись, ~975 000 записей/с (см. `bench/benchmark.php`).

### TPM 2.0 / vTPM
Мастер-ключ генерируется **внутри** TPM и наружу не отдаётся — наружу только операции `tpm2_encryptdecrypt`. Демо с симулятором:

```bash
# терминал 1: программный TPM
docker run --rm -it -v /tmp/logshield-tpm:/tmp/tpm ghcr.io/tpm2-software/tpm2-tss \
  swtpm socket --tpmstate dir=/tmp/tpm --tpm2 --server type=tcp,port=2321 ...

# терминал 2: приложение с бэкендом TPM
'key_backend' => 'tpm',
'key_backend_config' => ['tpm_work_dir' => '/tmp/logshield-tpm'],
```

### Vault / KMS
```php
'key_backend' => 'vault',   // использует VAULT_ADDR / VAULT_TOKEN
'key_backend' => 'kms',    // Yandex KMS: key_backend_config.kms_key_id + YC_IAM_TOKEN
```

## Целостность и аудит

```php
use LogShield\Integrity\Verifier;
use LogShield\Integrity\AnchorStore;

// Ключ цепочки узла = HMAC(DEK, 'chain|' || node_id) — как в конвейере
$verifier = new Verifier(fn (string $node): string => $dek); // см. examples/demo_tamper.php
$res = $verifier->verify($records, new AnchorStore('/var/log/app/anchors.json'));
// ok=false, firstBadSeq=2, reason: 'не сходится HMAC записи seq=2...'
```

Обнаруживаются: **подмена** записи, **удаление** из середины, **усечение** журнала (сверка с якорями внешнего хранилища).

## Тесты и метрики

```bash
php tests/run.php             # 34 теста: детекторы, конвейер, шифрование, верификатор
php bench/benchmark.php       # микробенчмарки ядра
php bench/before_after.php    # тест «до/после»: обычный журнал против LogShield
php examples/demo.php         # демонстрация конвейера
php examples/demo_tamper.php  # демонстрация обнаружения подделки журнала
```

### Тест «до/после» — мешает ли защита логированию

`php bench/before_after.php` сравнивает типовое журналирование в файл и LogShield (20 000 записей, PHP 8.3):

| Сценарий | мкс/запись | записей/с | Вывод |
|---|---|---|---|
| ДО: файловый журнал без защиты | 1.1 | ~936 000 | — |
| ПОСЛЕ: sync (полный конвейер в потоке) | 17.7 | ~56 500 | применимо к фоновым/CLI-воркерам |
| ПОСЛЕ: async (фаза 1 в потоке запроса) | 8.6 | ~117 000 | режим по умолчанию для веб-запросов |

Вывод: в потоке запроса защита добавляет ~8 мкс на запись при бюджете детекции 2000 мкс (запас ×230); память буфера ограничена ~48 КБ при batch_size=200; рост размера журнала ×3 (шифрование + метаданные HMAC) компенсируется сжатием на ротации.

Результаты на корпусе из 28 типовых записей (см. `tests/corpus/`):

| Метрика | Значение |
|---|---|
| Precision | 1.000 |
| Recall | 0.900 |
| F1 | 0.947 |
| Детекция L1 / L1+L2 / L1+L2+L3 | 2.4 / 4.1 / 7.6 мкс на запись |
| AES-256-GCM (AES-NI) | ~1.1 мкс на запись |
| Полный конвейер (sync / async-фаза-1) | 17.7 / 8.6 мкс на запись |

## Соответствие требованиям (фрагмент)

| Требование | Механизм LogShield |
|---|---|
| 152-ФЗ ст. 18.1, 19 — контроль мест обработки ПДн | детекция + минимизация состава ПДн в логах |
| ПП 1119, Приказ ФСТЭК №21 (ИСП.3, УКП) | AES-256-GCM, ключи в TPM/KMS/Vault (envelope encryption) |
| Приказ ФСТЭК №21 (АИД, целостность журналов) | HMAC-цепочки + якоря + верификатор |
| PCI DSS 3.3.1 (запрет хранения CVV) | действие `drop` для CVV |

## Конфигурация

| Параметр | По умолчанию | Описание |
|---|---|---|
| `levels` | `signatures, context` | включённые уровни детекции (L3 — opt-in) |
| `action` | `mask` | действие по умолчанию: mask/hash/encrypt/drop |
| `mode` | `async` | двухфазный конвейер или всё в потоке |
| `detection_budget_ms` | `2.0` | бюджет фазы 1; при превышении — маскировать всю запись |
| `on_crypto_failure` | `available` | `strict` — запись теряется; `available` — пишется с флагом `UNPROTECTED` |
| `key_backend` | `auto` | software / tpm / vault / kms / auto-детект окружения |
| `anchor_interval` | `100` | якорь цепочки каждые N записей |
| `rules` | `[]` | пользовательские правила: `[{pattern, action, level?}]` |
| `category_actions` | см. Config | действия по категориям данных (basic/special/card/credentials) |

## Ограничения

- TPM-бэкенд требует `tpm2-tools` >= 5.x и устройство `/dev/tpmrm0` (или swtpm-сокет); в managed Kubernetes без vTPM используйте Vault/KMS.
- L3 ловит только статистически «случайные» токены длиной ≥ 8; для специфичных внутренних идентификаторов пишите свои `rules`.
- `hash`-режим детерминирован в пределах узла (соль = производная от node_id); для сквозного сопоставления субъектов между узлами используйте общий `hash_pepper`.

## Лицензия

MIT.
