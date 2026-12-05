<?php

declare(strict_types=1);

namespace LogShield\Support;

/**
 * Математическая поддержка детекторов.
 *
 * Расчёты из проектной части курсового проекта:
 *  - энтропия Шеннона (уровень L3);
 *  - контрольные суммы: Лун (карты), ИНН, СНИЛС (уровень L1).
 */
final class Entropy
{
    /**
     * Энтропия Шеннона по символам строки, бит/символ.
     *
     * H(X) = -Σ p(i)·log2 p(i), где p(i) — частота i-го символа.
     *
     * Теоретический максимум для base64 (алфавит 64) = 6.0 бит/символ,
     * для base64url-токенов практически 4.8–5.8; естественный текст
     * (русский/английский) — 2.0–3.5 бит/символ.
     */
    public static function shannon(string $s): float
    {
        $len = strlen($s);
        if ($len === 0) {
            return 0.0;
        }
        $freq = count_chars($s, 1);
        $h = 0.0;
        foreach ($freq as $count) {
            $p = $count / $len;
            $h -= $p * log($p, 2);
        }
        return $h;
    }

    /**
     * Доля цифр в строке, 0..1.
     */
    public static function digitRatio(string $s): float
    {
        $len = strlen($s);
        if ($len === 0) {
            return 0.0;
        }
        return preg_match_all('/\d/', $s) / $len;
    }

    /**
     * Признак присутствия base64url-алфавита ('-', '_').
     */
    public static function hasBase64UrlChars(string $s): bool
    {
        return strpbrk($s, '-_') !== false;
    }
}
