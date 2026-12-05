<?php

declare(strict_types=1);

namespace LogShield\Crypto;

use LogShield\Config;
use LogShield\KeyBackend\KeyBackendInterface;

/**
 * Криптографический движок: AES-256-GCM + envelope encryption.
 *
 * - Каждая запись лога шифруется DEK (AES-256-GCM, IV 96 бит);
 * - DEK генерируется случайно один раз и обёртывается мастер-ключом
 *   бэкенда (TPM/Vault/KMS/software);
 * - Расшифрованный DEK кешируется в памяти с TTL — обращения к
 *   бэкенду происходят только при старте процесса и по истечении TTL,
 *   поэтому шифрование логов не зависит от latency бэкенда.
 *
 * AES-256-GCM через OpenSSL выполняется аппаратными инструкциями
 * AES-NI процессора (~1-2 мкс на запись) — измерено в bench/.
 */
final class CryptoEngine
{
    private const DEK_FILE = 'logshield.dek.wrapped';

    private string $dek;
    private string $wrappedDek;
    private float $dekLoadedAt = 0.0;

    public function __construct(
        private readonly KeyBackendInterface $backend,
        private readonly string $stateDir,
        private readonly int $dekCacheTtl = 300,
    ) {
        if (!is_dir($this->stateDir)) {
            @mkdir($this->stateDir, 0700, true);
        }
        $this->loadOrCreateDek();
    }

    /**
     * Шифрование записи лога.
     *
     * @return array{v:int, alg:string, key_id:string, iv:string, tag:string, ct:string}
     *         Заголовок + шифртекст (все бинарные поля в base64).
     */
    public function encrypt(string $plaintext): array
    {
        $iv = random_bytes(12);
        $tag = '';
        $ct = openssl_encrypt(
            $plaintext, 'aes-256-gcm', $this->dek(),
            OPENSSL_RAW_DATA, $iv, $tag
        );
        if ($ct === false) {
            throw new \RuntimeException('AES-GCM encrypt failed');
        }
        return [
            'v' => 1,
            'alg' => 'aes-256-gcm',
            'key_id' => $this->backend->keyId(),
            'iv' => base64_encode($iv),
            'tag' => base64_encode($tag),
            'ct' => base64_encode($ct),
        ];
    }

    /**
     * Расшифрование записи лога.
     *
     * @param array{iv:string, tag:string, ct:string, ...} $envelope
     */
    public function decrypt(array $envelope): string
    {
        $pt = openssl_decrypt(
            base64_decode($envelope['ct'], true),
            'aes-256-gcm',
            $this->dek(),
            OPENSSL_RAW_DATA,
            base64_decode($envelope['iv'], true),
            base64_decode($envelope['tag'], true)
        );
        if ($pt === false) {
            throw new \RuntimeException('AES-GCM decrypt failed (неверный ключ или повреждены данные)');
        }
        return $pt;
    }

    /**
     * Обёрнутый DEK — сохраняется рядом с логами (не является секретом
     * без мастер-ключа бэкенда).
     */
    public function wrappedDek(): string
    {
        return $this->wrappedDek;
    }

    public function backend(): KeyBackendInterface
    {
        return $this->backend;
    }

    /**
     * Производный ключ HMAC-цепочки узла (HKDF-подобно):
     *   K_node = HMAC-SHA256(DEK, 'chain|' || node_id)
     * Тот же вывод воспроизводит Verifier::withDek() при аудите.
     */
    public function chainKey(string $nodeId): string
    {
        return hash_hmac('sha256', 'chain|' . $nodeId, $this->dek(), true);
    }

    private function dek(): string
    {
        if ($this->dekCacheTtl > 0
            && (time() - $this->dekLoadedAt) > $this->dekCacheTtl
        ) {
            $this->dek = $this->backend->unwrap($this->wrappedDek);
            $this->dekLoadedAt = time();
        }
        return $this->dek;
    }

    private function loadOrCreateDek(): void
    {
        $path = $this->stateDir . '/' . self::DEK_FILE;
        if (file_exists($path)) {
            $this->wrappedDek = (string) file_get_contents($path);
            $this->dek = $this->backend->unwrap($this->wrappedDek);
            $this->dekLoadedAt = time();
            return;
        }
        // Создание DEK + обёртка мастер-ключом бэкенда
        $this->dek = random_bytes(32);
        $this->wrappedDek = $this->backend->wrap($this->dek);
        $this->dekLoadedAt = time();
        file_put_contents($path, $this->wrappedDek, LOCK_EX);
        @chmod($path, 0600);
    }
}
