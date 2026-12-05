<?php

declare(strict_types=1);

namespace LogShield\Detection;

use LogShield\Config;

/**
 * Уровень L2 — контекстный детектор.
 *
 * Смотрит на ИМЯ поля, а не на значение: пароли и токены часто не
 * имеют распознаваемого формата. Три источника контекста:
 *  1) ключи массива $context (PSR-3);
 *  2) пары key=value / key: value в тексте сообщения;
 *  3) HTTP-заголовки (Authorization: Bearer ...).
 */
final class ContextDetector implements DetectorInterface
{
    /** Имена полей, значения которых всегда конфиденциальны */
    private const SENSITIVE_KEYS = [
        'password', 'passwd', 'pwd', 'pass', 'secret', 'token', 'access_token',
        'refresh_token', 'id_token', 'auth', 'authorization', 'api_key',
        'apikey', 'api-key', 'private_key', 'client_secret', 'session_id',
        'sessionid', 'phpsessid', 'cookie', 'set-cookie', 'bearer', 'signature',
        'card_number', 'cardnumber', 'credit_card', 'cvv', 'cvc', 'csc',
        'pan', 'ssn', 'inn', 'snils', 'passport', 'passport_number',
        'phone', 'mobile', 'email', 'firstname', 'lastname', 'surname',
        'middlename', 'birthdate', 'birthday', 'address',
    ];

    public function __construct(private readonly Config $config)
    {
    }

    /**
     * Проверка значения из известного контекста: принимает имя поля
     * (ключ из $context или заголовок) и возвращает результат, если
     * имя является чувствительным.
     */
    public function detectByFieldName(string $field, string $value): ?DetectionResult
    {
        $norm = strtolower(trim($field));
        $norm = str_replace(['-', ' '], '_', $norm);

        if ($value === '' || strlen($value) < 3) {
            return null;
        }

        $category = null;
        $action = null;
        $type = 'secret';

        if ($norm === 'authorization' || str_starts_with($norm, 'authorization')) {
            $category = 'credentials';
            $action = 'hash';
            $type = 'authorization_header';
        } elseif (in_array($norm, ['cvv', 'cvc', 'csc'], true)) {
            // CVV хранить запрещено (PCI DSS 3.2/4.0 req. 3.3.1)
            $category = 'card_data';
            $action = 'drop';
            $type = 'cvv';
        } elseif (in_array($norm, ['card_number', 'cardnumber', 'credit_card', 'pan'], true)) {
            $category = 'card_data';
            $action = 'encrypt';
            $type = 'pan';
        } elseif (in_array($norm, ['inn', 'snils', 'passport', 'passport_number'], true)) {
            $category = 'personal_special';
            $action = 'encrypt';
            $type = $norm;
        } elseif (in_array($norm, ['phone', 'mobile', 'email', 'firstname', 'lastname', 'surname', 'middlename', 'birthdate', 'birthday', 'address'], true)) {
            $category = 'personal_basic';
            $action = 'mask';
            $type = $norm;
        } elseif (in_array($norm, self::SENSITIVE_KEYS, true)) {
            $category = 'credentials';
            $action = 'hash';
            $type = $norm;
        }

        if ($category === null) {
            return null;
        }

        // Категория из конфига может усилить действие
        $catAction = $this->config->categoryActions[$category] ?? null;
        if ($catAction !== null
            && DetectionResult::actionPriority($catAction) > DetectionResult::actionPriority($action)
        ) {
            $action = $catAction;
        }

        return new DetectionResult($type, $category, $action, 'L2', $value);
    }

    /**
     * Детекция пар key=value / key: value внутри текста сообщения.
     */
    public function detect(string $text): array
    {
        $found = [];
        if (preg_match_all(
            '/\b([A-Za-z_][A-Za-z0-9_-]{2,30})\s*[:=]\s*([^\s,;"\']{3,256})/',
            $text,
            $m,
            PREG_SET_ORDER
        )) {
            foreach ($m as [$all, $key, $value]) {
                $r = $this->detectByFieldName($key, $value);
                if ($r !== null) {
                    $found[$all] = $r;
                }
            }
        }
        // Заголовок Authorization в тексте
        if (preg_match_all(
            '/(?:Authorization|authorization)\s*:\s*(Bearer\s+[A-Za-z0-9._~+\/-]{8,}|Basic\s+[A-Za-z0-9+\/=]{8,})/',
            $text,
            $m
        )) {
            foreach (array_unique($m[0]) as $cand) {
                $found[$cand] = new DetectionResult(
                    'authorization_header',
                    'credentials',
                    'hash',
                    'L2',
                    $cand
                );
            }
        }
        return $found;
    }
}
