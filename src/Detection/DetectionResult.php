<?php

declare(strict_types=1);

namespace LogShield\Detection;

/**
 * Результат срабатывания детектора.
 */
final class DetectionResult
{
    /**
     * @param string $type     тип сущности: pan, cvv, snils, inn, passport,
     *                         email, phone, jwt, api_key, password, secret,
     *                         ip, custom, unknown_secret
     * @param string $category категория данных: personal_basic,
     *                         personal_special, card_data, credentials, custom
     * @param string $action   действие: mask|hash|encrypt|drop
     * @param string $level    уровень: L1|L2|L3|custom
     * @param string $matched  фрагмент, который был распознан
     */
    public function __construct(
        public readonly string $type,
        public readonly string $category,
        public readonly string $action,
        public readonly string $level,
        public readonly string $matched,
    ) {
    }

    /**
     * Приоритет действия при конфликте уровней: drop > encrypt > mask > hash.
     */
    public static function actionPriority(string $action): int
    {
        return match ($action) {
            'drop' => 4,
            'encrypt' => 3,
            'mask' => 2,
            'hash' => 1,
            default => 0,
        };
    }
}
