<?php

declare(strict_types=1);

namespace LogShield\Log;

/**
 * Лог-запись (уровень, сообщение, контекст PSR-3, канал, время).
 */
final class Record
{
    /**
     * @param array $context контекст PSR-3
     */
    public function __construct(
        public readonly string $level,
        public readonly string $message,
        public readonly array $context = [],
        public readonly string $channel = 'app',
        public readonly float $timestamp = 0.0,
    ) {
    }

    /**
     * Текст для детекции: сообщение + сериализованный контекст.
     */
    public function detectionText(): string
    {
        $ctx = '';
        foreach ($this->context as $k => $v) {
            $ctx .= ' ' . $k . '=' . (is_scalar($v) || $v === null ? var_export($v, true) : json_encode($v, JSON_UNESCAPED_UNICODE | JSON_PARTIAL_OUTPUT_ON_ERROR));
        }
        return $this->message . $ctx;
    }
}
