<?php

declare(strict_types=1);

namespace LogShield;

/**
 * Конфигурация LogShield.
 *
 * Все параметры имеют безопасные значения по умолчанию: библиотека
 * работает "из коробки" (software-ключ, синхронный режим маскирования),
 * а аппаратные корни доверия (TPM/KMS/Vault) включаются явно или через
 * key_backend=auto.
 */
final class Config
{
    /** Действие по умолчанию для обнаруженных данных: mask|hash|encrypt|drop */
    public string $action = 'mask';

    /** Стиль маскирования: partial|full */
    public string $maskStyle = 'partial';

    /** Включённые уровни детекции: 'signatures','context','entropy' */
    public array $levels = ['signatures', 'context'];

    /** Бэкенд ключей: auto|software|tpm|vault|kms */
    public string $keyBackend = 'auto';

    /** Параметры бэкендов ключей */
    public array $keyBackendConfig = [];

    /** Целостность журналов (HMAC-цепочка) */
    public bool $integrity = true;

    /** Якорная точка каждые N записей */
    public int $anchorInterval = 100;

    /** Хранилище якорей: путь к файлу или null */
    public ?string $anchorFile = null;

    /** Идентификатор узла для пер-узловой HMAC-цепочки */
    public string $nodeId = 'node-1';

    /** Режим конвейера: async|sync */
    public string $mode = 'async';

    /** Бюджет времени на детекцию одной записи, мс */
    public float $detectionBudgetMs = 2.0;

    /** Действие при превышении бюджета: mask_all|skip_detection */
    public string $onBudgetExceeded = 'mask_all';

    /** Политика при сбое шифрования:
     *  strict — запись не пишется (конфиденциальность важнее);
     *  available — пишется с флагом UNPROTECTED (доступность важнее).
     */
    public string $onCryptoFailure = 'available';

    /** Включать IP-адреса в детекцию (много ложных срабатываний) */
    public bool $detectIp = false;

    /** Пользовательские правила: [{pattern, action, level?}] */
    public array $rules = [];

    /** Хранилище защищённых логов: путь к файлу или null (только буфер) */
    public ?string $logFile = null;

    /** Максимальный размер пакета асинхронной фазы */
    public int $batchSize = 200;

    /** TTL кеша расшифрованного DEK, секунд (0 — на время жизни процесса) */
    public int $dekCacheTtl = 300;

    /** Категории данных: переопределяют действие по умолчанию */
    public array $categoryActions = [
        'personal_basic'  => 'mask',   // телефон, email
        'personal_special'=> 'encrypt',// паспорт, СНИЛС, ИНН
        'card_data'      => 'encrypt',// PAN; CVV запрещено хранить — обрабатывается как drop
        'credentials'    => 'hash',  // пароли, токены
    ];

    private function __construct()
    {
    }

    public static function default(): self
    {
        return new self();
    }

    /**
     * Создание конфигурации из массива (YAML-подобная структура).
     *
     * Ключи массива — snake_case, свойства — camelCase.
     *
     * @param array $cfg
     */
    public static function fromArray(array $cfg): self
    {
        $c = new self();
        // Свойство => ключ конфига (snake_case)
        $map = [
            'action'            => 'action',
            'maskStyle'         => 'mask_style',
            'keyBackend'        => 'key_backend',
            'keyBackendConfig'  => 'key_backend_config',
            'integrity'         => 'integrity',
            'anchorInterval'    => 'anchor_interval',
            'anchorFile'        => 'anchor_file',
            'nodeId'            => 'node_id',
            'mode'              => 'mode',
            'detectionBudgetMs'  => 'detection_budget_ms',
            'onBudgetExceeded'  => 'on_budget_exceeded',
            'onCryptoFailure'   => 'on_crypto_failure',
            'detectIp'          => 'detect_ip',
            'rules'             => 'rules',
            'logFile'           => 'log_file',
            'batchSize'         => 'batch_size',
            'dekCacheTtl'       => 'dek_cache_ttl',
            'levels'            => 'levels',
            'categoryActions'   => 'category_actions',
        ];
        foreach ($map as $prop => $key) {
            if (array_key_exists($key, $cfg)) {
                $c->{$prop} = $cfg[$key];
            }
        }
        return $c;
    }
}
