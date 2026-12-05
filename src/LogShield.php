<?php

declare(strict_types=1);

namespace LogShield;

use LogShield\Action\ActionApplier;
use LogShield\Crypto\CryptoEngine;
use LogShield\Detection\Cascade;
use LogShield\Integrity\AnchorStore;
use LogShield\Integrity\HmacChain;
use LogShield\KeyBackend\AutoKeyBackend;
use LogShield\KeyBackend\KeyBackendInterface;
use LogShield\Log\Record;

/**
 * Ядро LogShield: двухфазный конвейер защиты журналов.
 *
 * ФАЗА 1 (синхронная, в потоке запроса, бюджет ≤ detection_budget_ms):
 *   перехват записи → каскадная детекция L1/L2/L3 → маскирование →
 *   постановка в буфер. Fail-closed по данным: не уложились в бюджет —
 *   маскируем запись целиком. Fail-open по логированию: сбой защиты
 *   не роняет логику приложения.
 *
 * ФАЗА 2 (асинхронная): шифрование AES-256-GCM (AES-NI) →
 *   пер-узловая HMAC-цепочка → запись в хранилище → якорные точки.
 */
final class LogShield
{
    private Config $config;
    private Cascade $cascade;
    private ActionApplier $actions;
    private CryptoEngine $crypto;
    private HmacChain $chain;
    private AnchorStore $anchors;
    private KeyBackendInterface $backend;

    /** @var array<int, array{body: string, meta: array}> буфер фазы 1 */
    private array $buffer = [];

    /** @var resource|null */
    private $fileHandle = null;

    /** @var array<string, int> статистика для главы 4 */
    private array $stats = [
        'records' => 0,
        'masked_fragments' => 0,
        'dropped' => 0,
        'hashed' => 0,
        'encrypted_fragments' => 0,
        'encrypted_records' => 0,
        'budget_exceeded' => 0,
    ];

    private static bool $shutdownRegistered = false;

    /**
     * Создание экземпляра. $stateDir — каталог для обёрнутого DEK
     * и якорей (в докере — volume, не tmpfs с логами).
     */
    public function __construct(
        Config $config,
        private readonly string $stateDir = '/tmp/logshield-state',
    ) {
        $this->config = $config;
        $this->cascade = new Cascade($config);
        $this->backend = $this->makeBackend();
        $this->crypto = new CryptoEngine(
            $this->backend,
            $stateDir,
            $config->dekCacheTtl
        );
        $this->actions = new ActionApplier($config);
        $this->anchors = new AnchorStore($config->anchorFile);
        $this->chain = new HmacChain(
            $config->nodeId,
            $this->crypto->chainKey($config->nodeId),
            $this->anchors,
            $config->anchorInterval
        );
    }

    /**
     * ФАЗА 1 — синхронная обработка записи.
     *
     * Возвращает подготовленное (защищённое) сообщение; шифрование и
     * цепочка целостности выполняются в flush() фоново/батчами.
     */
    public function process(Record $record): void
    {
        $this->stats['records']++;

        // 1. Контекст PSR-3: значения чувствительных ключей
        $cleanContext = [];
        foreach ($record->context as $k => $v) {
            $val = is_scalar($v) || $v === null ? (string) $v : json_encode($v, JSON_UNESCAPED_UNICODE);
            $r = $this->cascade->detectContextValue((string) $k, (string) $val);
            if ($r !== null) {
                $this->stats[$this->statKey($r->action)]++;
                $cleanContext[$k] = $this->actions->apply($r, $val);
            } else {
                $cleanContext[$k] = $v;
            }
        }

        // 2. Каскад по тексту (сообщение + сериализованный контекст)
        $text = $record->message;
        $r = $this->cascade->run($record->detectionText());
        $found = $r['found'];

        if ($r['budgetExceeded']) {
            $this->stats['budget_exceeded']++;
            if ($this->config->onBudgetExceeded === 'mask_all') {
                // Fail-closed по данным
                $found = [];
                $text = $this->actions->maskFull();
            }
        }

        // 3. Применение действий к фрагментам сообщения.
        //    Длинные фрагменты первыми (чтобы маски не ломали вложенные).
        uksort($found, static fn ($a, $b) => strlen((string) $b) <=> strlen((string) $a));
        foreach ($found as $frag => $res) {
            $fragment = (string) $frag; // числовые ключи PHP — int
            $this->stats[$this->statKey($res->action)]++;
            if (str_contains($text, $fragment)) {
                $text = str_replace($fragment, $this->actions->apply($res, $fragment), $text);
            }
        }

        // 4. Постановка в буфер (async) или немедленная обработка (sync)
        $body = $this->canonRecord($record, $text, $cleanContext);
        if ($this->config->mode === 'async') {
            $this->buffer[] = $body;
            if (count($this->buffer) >= $this->config->batchSize) {
                $this->flush();
            }
            $this->registerShutdown();
        } else {
            $this->persist($body);
        }
    }

    /**
     * ФАЗА 2 — асинхронная: шифрование + HMAC-цепочка + запись.
     */
    public function flush(): void
    {
        if ($this->buffer === []) {
            if ($this->config->integrity && $this->chain->sequence() > 0) {
                $this->chain->publishAnchor();
            }
            return;
        }

        $batch = $this->buffer;
        $this->buffer = [];

        foreach ($batch as $body) {
            $this->persist($body);
        }
    }

    /**
     * Шифрование, подпись и запись одного тела записи.
     */
    private function persist(string $body): void
    {
        $meta = ['node' => $this->config->nodeId];

        try {
            if ($this->config->integrity) {
                $chainMeta = $this->chain->append($body);
                $meta['seq'] = $chainMeta['seq'];
                $meta['h'] = $chainMeta['h'];
            }

            $envelope = $this->crypto->encrypt($body);
            $this->stats['encrypted_records']++;
            $line = json_encode(
                ['meta' => $meta] + $envelope,
                JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES
            );
        } catch (\Throwable $e) {
            if ($this->config->onCryptoFailure === 'strict') {
                // Конфиденциальность важнее доступности: запись теряется
                error_log('[LogShield] strict: запись отброшена — ' . $e->getMessage());
                return;
            }
            // available: пишем с флагом (fail-open по логированию)
            $line = json_encode([
                'meta' => $meta + ['UNPROTECTED' => true],
                'plain' => $body,
            ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        }

        if ($this->config->logFile !== null) {
            $h = $this->file();
            @flock($h, LOCK_EX);
            fwrite($h, $line . "\n");
            @flock($h, LOCK_UN);
        }
    }

    /**
     * Каноническая сериализация записи — байт-в-байт то, что
     * подписывается HMAC-цепочкой (важно для верификатора).
     */
    private function canonRecord(Record $r, string $cleanMessage, array $cleanContext): string
    {
        return json_encode([
            'ts' => $r->timestamp > 0 ? $r->timestamp : microtime(true),
            'ch' => $r->channel,
            'lvl' => $r->level,
            'msg' => $cleanMessage,
            'ctx' => $cleanContext,
        ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    }

    /** @return resource */
    private function file()
    {
        if ($this->fileHandle === null) {
            $f = fopen($this->config->logFile ?? 'php://stdout', 'ab');
            if ($f === false) {
                throw new \RuntimeException('cannot open log file');
            }
            $this->fileHandle = $f;
        }
        return $this->fileHandle;
    }

    private function registerShutdown(): void
    {
        if (!self::$shutdownRegistered) {
            self::$shutdownRegistered = true;
            register_shutdown_function(function () {
                $this->flush();
            });
        }
    }

    private function makeBackend(): KeyBackendInterface
    {
        $type = $this->config->keyBackend;
        $cfg = $this->config->keyBackendConfig;

        return match ($type) {
            'software' => new KeyBackend\SoftwareKeyBackend($cfg['master_key'] ?? null),
            'tpm' => new KeyBackend\TpmKeyBackend($cfg['tpm_work_dir'] ?? '/tmp/logshield-tpm'),
            'vault' => new KeyBackend\VaultKeyBackend(
                $cfg['vault_addr'] ?? '',
                $cfg['vault_token'] ?? '',
                $cfg['vault_key'] ?? 'logshield-master'
            ),
            'kms' => new KeyBackend\KmsKeyBackend($cfg['kms_key_id'] ?? ''),
            default => new AutoKeyBackend($this->config),
        };
    }

    private function statKey(string $action): string
    {
        return match ($action) {
            'drop' => 'dropped',
            'hash' => 'hashed',
            'encrypt' => 'encrypted_fragments',
            default => 'masked_fragments',
        };
    }

    /**
     * Экспорт DEK для верификатора (аудит с доступом к бэкенду).
     */
    public function exportDekForAudit(): string
    {
        return $this->crypto->chainKey($this->config->nodeId);
    }

    public function crypto(): CryptoEngine
    {
        return $this->crypto;
    }

    public function anchors(): AnchorStore
    {
        return $this->anchors;
    }

    public function chain(): HmacChain
    {
        return $this->chain;
    }

    public function backendInfo(): string
    {
        return $this->backend->keyId();
    }

    public function stats(): array
    {
        return $this->stats + ['buffered' => count($this->buffer)];
    }

    public function __destruct()
    {
        if ($this->config->mode === 'async' && $this->buffer !== []) {
            $this->flush();
        }
    }
}
