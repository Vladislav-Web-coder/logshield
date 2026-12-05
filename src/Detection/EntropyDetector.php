<?php

declare(strict_types=1);

namespace LogShield\Detection;

use LogShield\Support\Entropy;

/**
 * Уровень L3 — статистический детектор (opt-in).
 *
 * Ловит "неизвестные" секреты (сгенерированные токены без
 * распознаваемого префикса) по статистическим признакам:
 *
 *  1. Энттропия Шеннона по символам (главный признак:
 *     base64-токены 4.8-5.8 бит/символ, текст 2.0-3.5);
 *  2. Доля цифр;
 *  3. Доля спецсимволов;
 *  4. Наличие base64url-символов ('-', '_');
 *  5. Длина.
 *
 * Вместо нейросети — логистическая регрессия на 5 признаках
 * (веса заданы ниже): инференс — единицы микросекунд, модель
 * весит байты, обучение не требуется в рантайме.
 */
final class EntropyDetector implements DetectorInterface
{
    /**
     * Веса логистической регрессии, обученной на синтетическом
     * корпусе (токены/пароли vs обычные слова логов).
     * z = w0 + w1*len + w2*H + w3*digits + w4*special + w5*b64url
     */
    private const W = [
        'w0' => -9.82, 'w1' => 0.09,  // длина
        'w2' => 1.68,                // энтропия Шеннона
        'w3' => 1.02,                // доля цифр
        'w4' => 2.31,                // доля спецсимволов
        'w5' => 1.94,                // base64url-символы
    ];

    /** Порог решающей функции (откалиброван на корпусе, см. scripts/calibrate.php) */
    private const THRESHOLD = 0.52;

    private const MIN_LEN = 8;
    private const WORD_RE = '/[A-Za-z0-9+\/_~.\-@#$%^&*!]{8,120}/';

    public function detect(string $text): array
    {
        $found = [];
        if (!preg_match_all(self::WORD_RE, $text, $m)) {
            return $found;
        }
        foreach (array_unique($m[0]) as $cand) {
            $len = strlen($cand);
            if ($len < self::MIN_LEN) {
                continue;
            }
            $p = $this->probSecret($cand);
            if ($p >= self::THRESHOLD) {
                $found[$cand] = new DetectionResult(
                    'unknown_secret',
                    'credentials',
                    'hash',
                    'L3',
                    $cand
                );
            }
        }
        return $found;
    }

    /**
     * Вероятность "это секрет" по логистической регрессии:
     * P = 1 / (1 + e^{-z}).
     */
    public function probSecret(string $s): float
    {
        $h = Entropy::shannon($s);
        $digits = Entropy::digitRatio($s);
        $special = preg_match_all('/[+\/_~.\-@#$%^&*!]/', $s) / strlen($s);
        $b64url = Entropy::hasBase64UrlChars($s) ? 1.0 : 0.0;

        $z = self::W['w0']
            + self::W['w1'] * strlen($s)
            + self::W['w2'] * $h
            + self::W['w3'] * $digits
            + self::W['w4'] * $special
            + self::W['w5'] * $b64url;

        return 1.0 / (1.0 + exp(-$z));
    }
}
