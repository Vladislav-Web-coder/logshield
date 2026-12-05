<?php

declare(strict_types=1);

namespace LogShield\KeyBackend;

/**
 * Программный бэкенд: мастер-ключ из переменной окружения.
 *
 * Только для разработки и тестирования — в продакшене ключ
 * располагается рядом с приложением, что не защищает от
 * компрометации контейнера. Библиотека помечает это warning'ом.
 */
final class SoftwareKeyBackend implements KeyBackendInterface
{
    private string $masterKey;

    /**
     * @param string|null $masterKey мастер-ключ; null → LOGSHIELD_MASTER_KEY →
     *                                 временный ключ (только dev, с warning)
     */
    public function __construct(?string $masterKey = null)
    {
        $masterKey ??= getenv('LOGSHIELD_MASTER_KEY') ?: null;
        if ($masterKey === null || $masterKey === '') {
            // Генерация и сохранение подсказки — для dev-режима.
            $masterKey = bin2hex(random_bytes(32));
            error_log(
                '[LogShield] WARNING: программный бэкенд ключей без LOGSHIELD_MASTER_KEY. '
                . 'Сгенерирован временный ключ — зашифрованные логи будет невозможно '
                . 'расшифровать после перезапуска процесса. Используйте TPM/Vault/KMS.'
            );
        }
        $this->masterKey = hash('sha256', $masterKey, true); // ровно 32 байта
    }

    /**
     * Обёртка DEK мастер-ключом (AES-256-GCM, формат iv‖tag‖ct).
     *
     * @param string $dek ключ шифрования записей журнала (32 байта)
     *
     * @return string обёрнутый DEK
     */
    public function wrap(string $dek): string
    {
        $iv = random_bytes(12);
        $tag = '';
        $ct = openssl_encrypt(
            $dek, 'aes-256-gcm', $this->masterKey,
            OPENSSL_RAW_DATA, $iv, $tag
        );
        if ($ct === false) {
            throw new \RuntimeException('wrap DEK failed');
        }
        return $iv . $tag . $ct;
    }

    /**
     * Снятие обёртки DEK.
     *
     * @param string $wrapped обёрнутый DEK
     *
     * @return string исходный DEK (32 байта)
     *
     * @throws \RuntimeException при неудачной расшифровке (неверный мастер-ключ)
     */
    public function unwrap(string $wrapped): string
    {
        $iv = substr($wrapped, 0, 12);
        $tag = substr($wrapped, 12, 16);
        $ct = substr($wrapped, 28);
        $dek = openssl_decrypt(
            $ct, 'aes-256-gcm', $this->masterKey,
            OPENSSL_RAW_DATA, $iv, $tag
        );
        if ($dek === false) {
            throw new \RuntimeException('unwrap DEK failed: неверный мастер-ключ');
        }
        return $dek;
    }

    /**
     * Идентификатор ключа (префикс sw: + первые 8 hex-символов отпечатка).
     *
     * @return string идентификатор вида sw:ab12cd34
     */
    public function keyId(): string
    {
        return 'sw:' . substr(bin2hex($this->masterKey), 0, 8);
    }

    /**
     * Software-бэкенд доступен всегда (корень доверия — переменная окружения).
     *
     * @return bool true
     */
    public function isAvailable(): bool
    {
        return true;
    }
}
