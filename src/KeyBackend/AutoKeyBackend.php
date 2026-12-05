<?php

declare(strict_types=1);

namespace LogShield\KeyBackend;

use LogShield\Config;

/**
 * Автоматический выбор бэкенда по окружению (key_backend: auto).
 *
 * Порядок: TPM (если устройство/инструменты доступны) →
 * Vault (если заданы VAULT_ADDR/VAULT_TOKEN) →
 * KMS (если задан YC_IAM_TOKEN) → software (dev, с warning).
 */
final class AutoKeyBackend implements KeyBackendInterface
{
    private KeyBackendInterface $resolved;

    /**
     * @param Config $config конфигурация (key_backend_config — параметры бэкендов)
     */
    public function __construct(Config $config)
    {
        $this->resolved = self::detect($config);
    }

    /**
     * Детекция доступного бэкенда: TPM → Vault → KMS → software.
     *
     * @param Config $config конфигурация
     *
     * @return KeyBackendInterface первый доступный бэкенд в порядке приоритета
     */
    public static function detect(Config $config): KeyBackendInterface
    {
        $cfg = $config->keyBackendConfig;

        try {
            $tpm = new TpmKeyBackend(
                $cfg['tpm_work_dir'] ?? '/tmp/logshield-tpm'
            );
            if ($tpm->isAvailable()) {
                return $tpm;
            }
        } catch (\Throwable) {
            // TPM недоступен — штатная деградация к следующему бэкенду
        }

        $vault = new VaultKeyBackend(
            $cfg['vault_addr'] ?? (string) (getenv('VAULT_ADDR') ?: ''),
            $cfg['vault_token'] ?? '',
            $cfg['vault_key'] ?? 'logshield-master'
        );
        if ($vault->isAvailable()) {
            return $vault;
        }

        if (!empty($cfg['kms_key_id'])) {
            $kms = new KmsKeyBackend($cfg['kms_key_id']);
            if ($kms->isAvailable()) {
                return $kms;
            }
        }

        return new SoftwareKeyBackend($cfg['master_key'] ?? null);
    }

    public function wrap(string $dek): string
    {
        return $this->resolved->wrap($dek);
    }

    public function unwrap(string $wrapped): string
    {
        return $this->resolved->unwrap($wrapped);
    }

    public function keyId(): string
    {
        return $this->resolved->keyId();
    }

    public function isAvailable(): bool
    {
        return $this->resolved->isAvailable();
    }

    /**
     * Выбранный бэкенд (для диагностики и тестов).
     *
     * @return KeyBackendInterface выбранный при конструировании бэкенд
     */
    public function inner(): KeyBackendInterface
    {
        return $this->resolved;
    }
}
