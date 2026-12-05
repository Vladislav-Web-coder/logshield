<?php

declare(strict_types=1);

namespace LogShield\Integration;

use LogShield\LogShield;
use Monolog\Handler\AbstractProcessingHandler;
use Monolog\LogRecord;

/**
 * Обработчик Monolog — точка интеграции для Laravel и Symfony
 * (обе платформы логируют через Monolog).
 *
 * Laravel (config/logging.php):
 *   'channels' => ['shield' => [
 *       'driver' => 'custom',
 *       'via' => fn() => new \Monolog\Logger('shield', [
 *           new \LogShield\Integration\MonologHandler($logShield)
 *       ]),
 *   ]]
 *
 * Symfony (monolog.yaml):
 *   services: ... tag: monolog.handler; затем добавить в каналы.
 */
final class MonologHandler extends AbstractProcessingHandler
{
    /**
     * @param LogShield $shield конвейер защиты журналов
     */
    public function __construct(private readonly LogShield $shield)
    {
        parent::__construct();
    }

    /**
     * Обработка записи Monolog: преобразование в Record LogShield
     * и передача в двухфазный конвейер.
     *
     * @param LogRecord $record запись Monolog (Monolog 2/3)
     *
     * @return void
     */
    protected function write(LogRecord $record): void
    {
        $this->shield->process(new \LogShield\Log\Record(
            $record->level->getName(),
            $record->message,
            $record->context,
            $record->channel
        ));
    }
}
