<?php

declare(strict_types=1);

namespace LogShield\Integration\Yii;

use LogShield\LogShield;
use Yii\Log\Target;

/**
 * Цель логирования Yii 3 (yiisoft/log).
 *
 * config/common/params.php:
 *   'yiisoft/log/target' => [
 *       new \LogShield\Integration\Yii\LogShieldTarget($logShield),
 *   ]
 *
 * Для Yii 2.0.x — отдельный адаптер LogShield\Integration\Yii2\LogShieldTarget
 * (наследует yii\log\Target; формат сообщений и API отличаются).
 */
final class LogShieldTarget extends Target
{
    /**
     * @param LogShield $shield экземпляр конвейера защиты журналов
     */
    public function __construct(private readonly LogShield $shield)
    {
        parent::__construct();
    }

    /**
     * Экспорт накопленных сообщений в защищённый журнал.
     *
     * @return void
     */
    public function export(): void
    {
        foreach ($this->getMessages() as $message) {
            [$text, $level, $category] = $message;
            $levelName = $this->levelName($level);
            $context = [];
            if (is_array($text)) {
                // Yii 2 формат: [0 => текст, 1 => контекст]
                $context = $text[1] ?? [];
                $text = $text[0] ?? '';
            }
            $this->shield->process(new \LogShield\Log\Record(
                $levelName,
                (string) $text,
                is_array($context) ? $context : [],
                (string) ($category ?? 'app')
            ));
        }
    }

    /**
     * Преобразование уровня yiisoft/log в уровень PSR-3.
     *
     * @param int|string $level уровень записи
     *
     * @return string одно из error|warning|info|debug
     */
    private function levelName(int|string $level): string
    {
        return match (true) {
            $level === 1 || $level === 'error' => 'error',
            $level === 2 || $level === 'warning' => 'warning',
            $level === 4 || $level === 'info' => 'info',
            default => 'debug',
        };
    }
}
