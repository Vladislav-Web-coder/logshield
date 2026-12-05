<?php

declare(strict_types=1);

namespace LogShield\Integration\Yii2;

use LogShield\LogShield;
use yii\base\InvalidConfigException;
use yii\log\Target;

/**
 * Цель логирования Yii 2.0.x (актуальная версия — 2.0.55;
 * PHP >= 8.1 — требование LogShield).
 *
 * Статус поддержки Yii 2: с 23.11.2026 — только исправления безопасности,
 * конец поддержки — 23.11.2027. Для новых проектов рекомендуется Yii 3
 * (адаптер LogShield\Integration\Yii\LogShieldTarget).
 *
 * Подключение (config/web.php или config/console.php):
 *   'components' => [
 *       'log' => [
 *           'targets' => [
 *               [
 *                   'class' => \LogShield\Integration\Yii2\LogShieldTarget::class,
 *                   'shield' => $shield, // экземпляр LogShield (создать в bootstrap)
 *                   'levels' => ['error', 'warning', 'info'],
 *               ],
 *           ],
 *       ],
 *   ],
 */
class LogShieldTarget extends Target
{
    /**
     * @var LogShield экземпляр конвейера защиты (обязателен)
     */
    public LogShield $shield;

    /**
     * Проверка обязательного свойства shield.
     *
     * @return void
     *
     * @throws InvalidConfigException если shield не задан
     */
    public function init(): void
    {
        parent::init();

        if (!isset($this->shield)) {
            throw new InvalidConfigException('LogShieldTarget::$shield must be set');
        }
    }

    /**
     * Экспорт накопленных сообщений в защищённый журнал.
     *
     * Формат сообщения Yii 2: [text, level, category, timestamp, traces, memory].
     *
     * @return void
     */
    public function export(): void
    {
        foreach ($this->messages as $message) {
            [$text, $level, $category] = $message;

            $context = [];
            if (is_array($text)) {
                // формат [0 => текст, 1 => контекст]
                $context = $text[1] ?? [];
                $text = $text[0] ?? '';
            }

            $this->shield->process(new \LogShield\Log\Record(
                $this->levelName(is_int($level) ? $level : (string) $level),
                (string) $text,
                is_array($context) ? $context : [],
                (string) ($category ?? 'application')
            ));
        }
    }

    /**
     * Преобразование уровня Yii 2 в уровень PSR-3.
     *
     * @param int|string $level уровень из \yii\log\Logger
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
