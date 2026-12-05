<?php

declare(strict_types=1);

namespace LogShield\Action;

use LogShield\Config;
use LogShield\Detection\DetectionResult;

/**
 * Действия над обнаруженными фрагментами: маскирование, хеширование.
 * Шифрование выполняется на уровне записи (CryptoEngine) в async-фазе,
 * drop — исключение фрагмента из записи.
 */
final class ActionApplier
{
    /** Соль хеширования для режима hash (обратимое у оператора по справочнику) */
    private string $hashPepper;

    public function __construct(private readonly Config $config, ?string $hashPepper = null)
    {
        // Пере-генерировать на каждый процесс нельзя: hash-режим должен
        // быть стабильным для сопоставления. Поэтому переиспользуем
        // ключ бэкенда, если передан, иначе детерминированная соль.
        $this->hashPepper = $hashPepper
            ?? hash('sha256', __CLASS__ . '|' . $config->nodeId, true);
    }

    /**
     * Применить действие к фрагменту.
     */
    public function apply(DetectionResult $result, string $fragment): string
    {
        return match ($result->action) {
            'drop' => $this->drop($fragment),
            'hash' => $this->hash($fragment),
            'encrypt' => $this->maskPartial($fragment),
            'mask' => $this->config->maskStyle === 'full'
                ? $this->maskFull()
                : $this->maskPartial($fragment),
            default => $this->maskPartial($fragment),
        };
    }

    /**
     * drop: фрагмент удаляется (CVV и т.п.).
     */
    public function drop(string $fragment): string
    {
        return '[removed]';
    }

    /**
     * hash: детерминированный псевдоним (первые 12 hex SHA-256-HMAC).
     * Позволяет сопоставлять записи об одном субъекте, не раскрывая данных.
     */
    public function hash(string $fragment): string
    {
        $h = hash_hmac('sha256', $fragment, $this->hashPepper);
        return '§' . substr($h, 0, 12);
    }

    /**
     * partial: Pass****23 — сохраняется структура, данные скрыты.
     */
    public function maskPartial(string $fragment): string
    {
        $len = strlen($fragment);
        if ($len <= 4) {
            return str_repeat('*', $len);
        }
        $keep = $len > 8 ? 2 : 1;
        return substr($fragment, 0, $keep)
            . str_repeat('*', min($len - 2 * $keep, 12))
            . substr($fragment, -$keep);
    }

    /**
     * full: полный маской.
     */
    public function maskFull(): string
    {
        return '[masked]';
    }
}
