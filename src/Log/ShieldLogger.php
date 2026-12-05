<?php

declare(strict_types=1);

namespace LogShield\Log;

use LogShield\LogShield;

/**
 * Логгер в стиле PSR-3 (интерфейсов не требует — совместим с
 * psr/log через duck typing, при наличии установленного psr/log
 * реализует Psr\Log\LoggerInterface).
 *
 * Все записи проходят двухфазный конвейер LogShield.
 */
class ShieldLogger extends AbstractLogger
{
    /**
     * @param LogShield $shield конвейер защиты
     * @param string $channel имя канала (аналог channel Monolog)
     */
    public function __construct(
        private readonly LogShield $shield,
        private readonly string $channel = 'app',
    ) {
    }

    /**
     * Делегирует запись конвейеру LogShield (фаза 1 — синхронная).
     *
     * @param string $level уровень PSR-3
     * @param string $message текст сообщения
     * @param array $context контекст PSR-3
     *
     * @return void
     */
    protected function write(string $level, string $message, array $context = []): void
    {
        $this->shield->process(new Record(
            $level,
            $message,
            $context,
            $this->channel
        ));
    }

    /**
     * Доступ к ядру конвейера (сброс буфера, верификация цепочки).
     *
     * @return LogShield экземпляр конвейера
     */
    public function shield(): LogShield
    {
        return $this->shield;
    }
}
