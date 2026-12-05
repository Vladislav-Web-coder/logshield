<?php

declare(strict_types=1);

namespace LogShield\KeyBackend;

/**
 * Бэкенд HashiCorp Vault (transit engine).
 *
 * Мастер-ключ живёт в Vault (в проде часто с поддержкой HSM/auto-unseal),
 * наружу отдаются только криптооперации: encrypt/decrypt по HTTP API.
 * Подходит для контейнерных и облачных развёртываний — стандартный
 * вариант для "прод в облаке".
 *
 * Требуется: VAULT_ADDR, VAULT_TOKEN (или AppRole через конфиг).
 */
final class VaultKeyBackend implements KeyBackendInterface
{
    /**
     * @param string $addr    адрес Vault (https://vault:8200); '' → VAULT_ADDR
     * @param string $token   токен доступа; '' → VAULT_TOKEN
     * @param string $keyName имя ключа transit
     */
    public function __construct(
        private readonly string $addr,
        private readonly string $token,
        private readonly string $keyName = 'logshield-master',
    ) {
    }

    /**
     * Бэкенд доступен, если заданы адрес и токен.
     *
     * @return bool true если бэкенд сконфигурирован
     */
    public function isAvailable(): bool
    {
        $addr = $this->addr !== '' ? $this->addr : getenv('VAULT_ADDR');
        $tok = $this->token !== '' ? $this->token : getenv('VAULT_TOKEN');
        return $addr !== false && $addr !== '' && $tok !== false && $tok !== '';
    }

    /**
     * Обёртка DEK движком transit (POST /v1/transit/encrypt/{key}).
     *
     * @param string $dek ключ шифрования записей (32 байта)
     *
     * @return string обёрнутый DEK (vault:v1:...)
     */
    public function wrap(string $dek): string
    {
        $r = $this->call('POST', '/v1/transit/encrypt/' . rawurlencode($this->keyName), [
            'plaintext' => base64_encode($dek),
        ]);
        return (string) ($r['data']['ciphertext'] ?? '');
    }

    /**
     * Снятие обёртки DEK движком transit (POST /v1/transit/decrypt/{key}).
     *
     * @param string $wrapped обёрнутый DEK (vault:v1:...)
     *
     * @return string исходный DEK (32 байта)
     *
     * @throws \RuntimeException при неудачном ответе Vault
     */
    public function unwrap(string $wrapped): string
    {
        $r = $this->call('POST', '/v1/transit/decrypt/' . rawurlencode($this->keyName), [
            'ciphertext' => $wrapped,
        ]);
        $pt = $r['data']['plaintext'] ?? null;
        if (!is_string($pt)) {
            throw new \RuntimeException('Vault unwrap failed');
        }
        return (string) base64_decode($pt, true);
    }

    /**
     * Идентификатор ключа (префикс vault: + имя ключа transit).
     *
     * @return string идентификатор вида vault:logshield-master
     */
    public function keyId(): string
    {
        return 'vault:' . $this->keyName;
    }

    /**
     * Ленивое создание ключа transit (если ещё нет).
     *
     * @param string $addr    адрес Vault
     * @param string $token   токен доступа
     * @param string $keyName имя создаваемого ключа
     *
     * @return void
     */
    public static function ensureKey(string $addr, string $token, string $keyName): void
    {
        (new self($addr, $token, $keyName))->call(
            'POST',
            '/v1/transit/keys/' . rawurlencode($keyName),
            []
        );
    }

    /** @return array<string, mixed> */
    private function call(string $method, string $path, array $body): array
    {
        $ch = curl_init();
        if ($ch === false) {
            throw new \RuntimeException('curl init failed');
        }
        $headers = [
            'X-Vault-Token: ' . $this->effectiveToken(),
            'Content-Type: application/json',
        ];
        curl_setopt_array($ch, [
            CURLOPT_URL => $this->effectiveAddr() . $path,
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 5,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_POSTFIELDS => json_encode($body, JSON_UNESCAPED_SLASHES),
        ]);
        $resp = curl_exec($ch);
        $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        if (!is_string($resp) || $code >= 400) {
            throw new \RuntimeException(
                'Vault HTTP error ' . $code . ': ' . substr((string) $resp, 0, 200)
            );
        }
        return $resp === '' ? [] : (array) json_decode($resp, true);
    }

    private function effectiveAddr(): string
    {
        return $this->addr !== '' ? $this->addr : (string) getenv('VAULT_ADDR');
    }

    private function effectiveToken(): string
    {
        return $this->token !== '' ? $this->token : (string) getenv('VAULT_TOKEN');
    }
}
