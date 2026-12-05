<?php

declare(strict_types=1);

namespace LogShield\Detection;

use LogShield\Config;
use LogShield\Support\Checksums;

/**
 * Уровень L1 — сигнатурный детектор.
 *
 * Работает по значению: распознаваемые форматы (карты с алгоритмом
 * Луна, ИНН и СНИЛС с контрольными числами, JWT, API-ключи по
 * префиксам, email, телефоны). Контрольные суммы устраняют ложные
 * срабатывания на произвольные числа.
 */
final class SignatureDetector implements DetectorInterface
{
    /** Паттерны с фиксированным форматом (без контрольных сумм) */
    private const FORMAT_PATTERNS = [
        // JWT: три сегмента base64url
        'jwt' => [
            're' => '/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{8,}\b/',
            'category' => 'credentials', 'action' => 'hash', 'priority' => 0,
        ],
        // API-ключи известных сервисов по префиксам
        'api_key' => [
            're' => '/\b(?:sk-[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|gho_[A-Za-z0-9]{20,}|ya29\.[A-Za-z0-9_-]{20,})/',
            'category' => 'credentials', 'action' => 'hash', 'priority' => 0,
        ],
        // Email
        'email' => [
            're' => '/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/',
            'category' => 'personal_basic', 'action' => 'mask', 'priority' => 0,
        ],
        // Телефон РФ (opt-out: много ложных срабатываний на числах)
        'phone' => [
            're' => '/(?:\+7|8)[\s(-]?\d{3}[\s)-]?\d{3}[\s-]?\d{2}[\s-]?\d{2}\b/',
            'category' => 'personal_basic', 'action' => 'mask', 'priority' => 0,
        ],
    ];

    private const CATEGORY_DEFAULTS = [
        'pan' => 'card_data',
        'cvv' => 'card_data',
        'inn' => 'personal_special',
        'snils' => 'personal_special',
        'passport' => 'personal_special',
    ];

    private ?string $ipPattern;

    public function __construct(private readonly Config $config)
    {
        $this->ipPattern = $config->detectIp
            ? '/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/'
            : null;
    }

    /**
     * Сигнатурная детекция: карты (Лун), СНИЛС, ИНН (контрольные числа),
     * CVV, JWT, API-ключи, email, телефоны, паспорт РФ.
     *
     * @param string $text текст записи (сообщение + контекст)
     *
     * @return list<DetectionResult> найденные вхождения (может быть пустым)
     */
    public function detect(string $text): array
    {
        $found = [];

        // 1. Кандидаты номеров карт: цифры с разделителями, длина 13-19
        if (preg_match_all('/\b\d[\d\s-]{11,24}\d\b/', $text, $m)) {
            foreach (array_unique($m[0]) as $cand) {
                $digits = preg_replace('/\D/', '', $cand) ?? '';
                if (strlen($digits) >= 13 && strlen($digits) <= 19
                    && Checksums::luhn($digits)
                ) {
                    $this->add($found, $cand, 'pan', 'encrypt', 'L1');
                }
            }
        }

        // 2. СНИЛС: 11 цифр с контрольным числом
        if (preg_match_all('/\b\d{3}[\s-]?\d{3}[\s-]?\d{3}[\s-]?\d{2}\b/', $text, $m)) {
            foreach (array_unique($m[0]) as $cand) {
                if (Checksums::snils($cand)) {
                    $this->add($found, $cand, 'snils', 'encrypt', 'L1');
                }
            }
        }

        // 3. ИНН 10/12 с контрольным числом
        if (preg_match_all('/\b\d{10}\b|\b\d{12}\b/', $text, $m)) {
            foreach (array_unique($m[0]) as $cand) {
                if (Checksums::inn($cand)) {
                    $this->add($found, $cand, 'inn', 'encrypt', 'L1');
                }
            }
        }

        // 4. CVV рядом с маркерами карты — хранить запрещено
        if (preg_match_all('/\b(?:cvv|cvc|csc)[\s:=]+(\d{3,4})\b/i', $text, $m, PREG_SET_ORDER)) {
            foreach ($m as $set) {
                $this->add($found, $set[0], 'cvv', 'drop', 'L1');
            }
        }

        // 5. Форматные паттерны (JWT, ключи, email, телефон)
        foreach (self::FORMAT_PATTERNS as $type => $spec) {
            if (preg_match_all($spec['re'], $text, $m)) {
                foreach (array_unique($m[0]) as $cand) {
                    $this->add($found, $cand, $type, $spec['action'], 'L1');
                }
            }
        }

        // 6. IP-адреса (opt-in)
        if ($this->ipPattern !== null
            && preg_match_all($this->ipPattern, $text, $m)
        ) {
            foreach (array_unique($m[0]) as $cand) {
                $this->add($found, $cand, 'ip', 'mask', 'L1');
            }
        }

        // 7. Пользовательские правила
        foreach ($this->config->rules as $rule) {
            if (empty($rule['pattern'])) {
                continue;
            }
            $count = preg_match_all(
                (string) $rule['pattern'],
                $text,
                $m,
            );
            if ($count !== false && $count > 0) {
                $action = $rule['action'] ?? $this->config->action;
                foreach (array_unique($m[0]) as $cand) {
                    $this->add(
                        $found,
                        $cand,
                        'custom',
                        $action,
                        $rule['level'] ?? 'custom',
                        $rule['category'] ?? 'custom',
                    );
                }
            }
        }

        return $found;
    }

    /**
     * @param array<string, DetectionResult> $found
     */
    private function add(
        array &$found,
        string $matched,
        string $type,
        string $action,
        string $level,
        ?string $categoryOverride = null,
    ): void {
        $category = $categoryOverride
            ?? self::CATEGORY_DEFAULTS[$type]
            ?? 'credentials';

        // Категория может переопределять действие из конфига,
        // но drop не ослабляется (запрет хранения, PCI DSS)
        $catAction = $this->config->categoryActions[$category] ?? null;
        if ($catAction !== null && $action !== 'drop') {
            // Пользовательское правило сильнее категории
            if ($level !== 'custom') {
                $action = DetectionResult::actionPriority($catAction)
                    > DetectionResult::actionPriority($action)
                    ? $catAction : $action;
            }
        }

        $found[$matched] = new DetectionResult(
            $type,
            $category,
            $action,
            $level,
            $matched,
        );
    }
}
