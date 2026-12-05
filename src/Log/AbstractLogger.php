<?php

declare(strict_types=1);

namespace LogShield\Log;

/**
 * Базовый логгер уровнями PSR-3 (duck-typing совместим с
 * Psr\Log\LoggerInterface). Если psr/log установлен, класс
 * LogShield\Log\PsrLoggerBridge реализует интерфейс напрямую.
 */
abstract class AbstractLogger
{
    public function emergency(string|\Stringable $message, array $context = []): void
    {
        $this->write('emergency', (string) $message, $context);
    }

    public function alert(string|\Stringable $message, array $context = []): void
    {
        $this->write('alert', (string) $message, $context);
    }

    public function critical(string|\Stringable $message, array $context = []): void
    {
        $this->write('critical', (string) $message, $context);
    }

    public function error(string|\Stringable $message, array $context = []): void
    {
        $this->write('error', (string) $message, $context);
    }

    public function warning(string|\Stringable $message, array $context = []): void
    {
        $this->write('warning', (string) $message, $context);
    }

    public function notice(string|\Stringable $message, array $context = []): void
    {
        $this->write('notice', (string) $message, $context);
    }

    public function info(string|\Stringable $message, array $context = []): void
    {
        $this->write('info', (string) $message, $context);
    }

    public function debug(string|\Stringable $message, array $context = []): void
    {
        $this->write('debug', (string) $message, $context);
    }

    public function log($level, string|\Stringable $message, array $context = []): void
    {
        $this->write(is_string($level) ? $level : 'info', (string) $message, $context);
    }

    /**
     * Точка расширения: отправка записи в конвейер защиты.
     *
     * @param string $level уровень PSR-3 (error, warning, info, ...)
     * @param string $message текст сообщения
     * @param array $context контекст PSR-3
     *
     * @return void
     */
    abstract protected function write(string $level, string $message, array $context): void;
}
