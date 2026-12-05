<?php

declare(strict_types=1);

namespace LogShield\KeyBackend;

/**
 * Бэкенд TPM 2.0 / vTPM.
 *
 * Мастер-ключ генерируется ВНУТРИ TPM и наружу не отдаётся —
 * наружу выполняются только криптооперации через tpm2-tools.
 * Используются команды:
 *   - tpm2_createprimary    — корневой ключ в TPM (иерархия ENDORSEMENT/OWNER);
 *   - tpm2_create/tpm2_load  — ключ шифрования (restricted decryption key);
 *   - tpm2_encryptdecrypt    — обёртка/развёртка DEK.
 *
 * Ключ атомарно сохраняется в контексте TPM: компрометация
 * контейнера не даёт доступа к мастер-ключу.
 *
 * Требования: tpm2-tools >= 5.x, устройство /dev/tpmrm0 (или swtpm).
 */
final class TpmKeyBackend implements KeyBackendInterface
{
    private const CT_TIMEOUT = 10;

    /** Имя контекста корневого ключа в рабочей директории */
    private string $ctxDir;

    private ?string $keyIdCache = null;

    public function __construct(
        private readonly string $workDir = '/tmp/logshield-tpm',
        private readonly string $tpmDevice = '/dev/tpmrm0',
        private readonly string $toolsPrefix = '',
    ) {
        if (!is_dir($this->workDir)) {
            @mkdir($this->workDir, 0700, true);
        }
        $this->ctxDir = $this->workDir;
    }

    public function isAvailable(): bool
    {
        if (!function_exists('exec')) {
            return false;
        }
        if (!file_exists($this->tpmDevice)) {
            // Пытаемся swtpm-сокет (Docker demo, см. README)
            $sock = $this->workDir . '/tpm.sock';
            return file_exists($sock) || self::toolsPresent($this->toolsPrefix);
        }
        return self::toolsPresent($this->toolsPrefix);
    }

    /**
     * Обёртка DEK: шифрование ключом, который существует только в TPM.
     */
    public function wrap(string $dek): string
    {
        $this->ensureKey();
        $in = $this->tmpFile($dek);
        $out = $this->tmpPath('out');
        $cmd = sprintf(
            '%stpm2_encryptdecrypt -c %s -i %s -o %s 2>%s',
            escapeshellcmd($this->toolsPrefix),
            escapeshellarg($this->ctxDir . '/key.ctx'),
            escapeshellarg($in),
            escapeshellarg($out),
            escapeshellarg($this->tmpPath('err'))
        );
        @exec($cmd, $o, $code);
        @unlink($in);
        if ($code !== 0 || !file_exists($out)) {
            throw new \RuntimeException('TPM wrap failed: ' . $this->lastError());
        }
        return (string) file_get_contents($out);
    }

    public function unwrap(string $wrapped): string
    {
        $this->ensureKey();
        $in = $this->tmpFile($wrapped);
        $out = $this->tmpPath('out');
        $cmd = sprintf(
            '%stpm2_encryptdecrypt -d -c %s -i %s -o %s 2>%s',
            escapeshellcmd($this->toolsPrefix),
            escapeshellarg($this->ctxDir . '/key.ctx'),
            escapeshellarg($in),
            escapeshellarg($out),
            escapeshellarg($this->tmpPath('err'))
        );
        @exec($cmd, $o, $code);
        @unlink($in);
        if ($code !== 0 || !file_exists($out)) {
            throw new \RuntimeException('TPM unwrap failed: ' . $this->lastError());
        }
        return (string) file_get_contents($out);
    }

    public function keyId(): string
    {
        if ($this->keyIdCache === null) {
            $this->keyIdCache = 'tpm:' . substr(
                hash('sha256', $this->ctxDir . '|' . php_uname('n')),
                0,
                8
            );
        }
        return $this->keyIdCache;
    }

    /**
     * Создание ключа шифрования внутри TPM (однократно, лениво).
     */
    private function ensureKey(): void
    {
        $keyCtx = $this->ctxDir . '/key.ctx';
        $primaryCtx = $this->ctxDir . '/primary.ctx';
        $keyPriv = $this->ctxDir . '/key.priv';
        $keyPub = $this->ctxDir . '/key.pub';

        if (file_exists($keyCtx)) {
            return;
        }

        $pre = escapeshellcmd($this->toolsPrefix);

        if (!file_exists($primaryCtx)) {
            @exec(sprintf(
                '%stpm2_createprimary -C o -g sha256 -G rsa2048 -c %s 2>%s',
                $pre,
                escapeshellarg($primaryCtx),
                escapeshellarg($this->tmpPath('err'))
            ), $o, $code);
            if ($code !== 0) {
                throw new \RuntimeException('TPM createprimary failed: ' . $this->lastError());
            }
        }

        @exec(sprintf(
            '%stpm2_create -C %s -g sha256 -G rsa2048 -u %s -r %s 2>%s',
            $pre,
            escapeshellarg($primaryCtx),
            escapeshellarg($keyPub),
            escapeshellarg($keyPriv),
            escapeshellarg($this->tmpPath('err'))
        ), $o, $code);
        if ($code !== 0) {
            throw new \RuntimeException('TPM create failed: ' . $this->lastError());
        }

        @exec(sprintf(
            '%stpm2_load -C %s -u %s -r %s -c %s 2>%s',
            $pre,
            escapeshellarg($primaryCtx),
            escapeshellarg($keyPub),
            escapeshellarg($keyPriv),
            escapeshellarg($keyCtx),
            escapeshellarg($this->tmpPath('err'))
        ), $o, $code);
        if ($code !== 0) {
            throw new \RuntimeException('TPM load failed: ' . $this->lastError());
        }
    }

    private function tmpPath(string $name): string
    {
        return $this->ctxDir . '/' . $name . '.' . getmypid();
    }

    private function tmpFile(string $data): string
    {
        $p = $this->tmpPath('in');
        file_put_contents($p, $data);
        return $p;
    }

    private function lastError(): string
    {
        $e = @file_get_contents($this->tmpPath('err'));
        return $e === false || $e === '' ? 'unknown' : trim((string) $e);
    }

    private static function toolsPresent(string $prefix): bool
    {
        $out = @exec($prefix . 'tpm2_getcap --version 2>/dev/null', $o, $code);
        return $code === 0 && str_contains((string) $out, 'version');
    }
}
