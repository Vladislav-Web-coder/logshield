<?php

declare(strict_types=1);

namespace LogShield\KeyBackend;

/**
 * Бэкенд Yandex Cloud KMS (прототип).
 *
 * Облако даёт управляемый корень доверия: ключи KMS не покидают
 * облако, операции шифрования выполняются через API. Подходит
 * для развёртываний в Yandex Cloud; AWS KMS подключается
 * аналогично (prototype см. README).
 */
final class KmsKeyBackend implements KeyBackendInterface
{
    /**
     * @param string      $keyId   идентификатор ключа KMS
     * @param string|null $iamToken IAM-токен; null → переменная YC_IAM_TOKEN
     * @param string      $endpoint endpoint KMS API
     */
    public function __construct(
        private readonly string $keyId,
        private readonly ?string $iamToken = null,
        private readonly string $endpoint = 'https://kms.yandex',
    ) {
    }

    /**
     * Бэкенд доступен, если задан keyId и IAM-токен.
     *
     * @return bool true если бэкенд сконфигурирован
     */
    public function isAvailable(): bool
    {
        $iam = $this->iamToken ?? getenv('YC_IAM_TOKEN');
        return $this->keyId !== '' && $iam !== false && $iam !== '';
    }

    /**
     * Обёртка DEK облачным ключом (API /kms/v1/keys/encrypt).
     *
     * @param string $dek ключ шифрования записей (32 байта)
     *
     * @return string обёрнутый DEK (base64 ciphertext KMS)
     */
    public function wrap(string $dek): string
    {
        $r = $this->call('/kms/v1/keys/encrypt', [
            'keyId' => $this->keyId,
            'plaintext' => base64_encode($dek),
        ]);
        return (string) ($r['ciphertext'] ?? '');
    }

    /**
     * Снятие обёртки DEK (API /kms/v1/keys/decrypt).
     *
     * @param string $wrapped обёрнутый DEK
     *
     * @return string исходный DEK (32 байта)
     *
     * @throws \RuntimeException при неудачном ответе KMS
     */
    public function unwrap(string $wrapped): string
    {
        $r = $this->call('/kms/v1/keys/decrypt', [
            'keyId' => $this->keyId,
            'ciphertext' => $wrapped,
        ]);
        $pt = $r['plaintext'] ?? null;
        if (!is_string($pt)) {
            throw new \RuntimeException('KMS unwrap failed');
        }
        return (string) base64_decode($pt, true);
    }

    /**
     * Идентификатор ключа (префикс kms: + начало keyId).
     *
     * @return string идентификатор вида kms:abj12...
     */
    public function keyId(): string
    {
        return 'kms:' . substr($this->keyId, 0, 16);
    }

    /** @return array<string, mixed> */
    private function call(string $path, array $body): array
    {
        $token = $this->iamToken ?? getenv('YC_IAM_TOKEN');
        $ch = curl_init();
        if ($ch === false) {
            throw new \RuntimeException('curl init failed');
        }
        curl_setopt_array($ch, [
            CURLOPT_URL => $this->endpoint . $path,
            CURLOPT_POST => true,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 5,
            CURLOPT_HTTPHEADER => [
                'Authorization: Bearer ' . $token,
                'Content-Type: application/json',
            ],
            CURLOPT_POSTFIELDS => json_encode($body, JSON_UNESCAPED_SLASHES),
        ]);
        $resp = curl_exec($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        if (!is_string($resp) || $code >= 400) {
            throw new \RuntimeException(
                'KMS HTTP error ' . $code . ': ' . substr((string) $resp, 0, 200)
            );
        }
        return (array) json_decode($resp, true);
    }
}
