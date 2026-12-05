<?php

declare(strict_types=1);

namespace LogShield\Support;

/**
 * Контрольные суммы для уровня L1.
 *
 * Превращают "regex на цифры" в точный детектор: числовая
 * последовательность считается сущностью только если проходит
 * контрольную сумму соответствующего стандарта.
 */
final class Checksums
{
    /**
     * Алгоритм Луна (ISO/IEC 7812-1) для номеров банковских карт.
     * Отсекает ~90% случайных 16-значных чисел.
     */
    public static function luhn(string $digits): bool
    {
        $digits = preg_replace('/\D/', '', $digits) ?? '';
        $len = strlen($digits);
        if ($len < 13 || $len > 19) {
            return false;
        }
        $sum = 0;
        $alt = false;
        for ($i = $len - 1; $i >= 0; $i--) {
            $n = (int) $digits[$i];
            if ($alt) {
                $n *= 2;
                if ($n > 9) {
                    $n -= 9;
                }
            }
            $sum += $n;
            $alt = !$alt;
        }
        return $sum % 10 === 0;
    }

    /**
     * Контрольное число ИНН (10- и 12-значный, стандарт ФНС).
     */
    public static function inn(string $digits): bool
    {
        $digits = preg_replace('/\D/', '', $digits) ?? '';
        $len = strlen($digits);
        if ($len === 10) {
            $w = [2, 4, 10, 3, 5, 9, 4, 6, 8];
            $sum = 0;
            foreach ($w as $i => $coef) {
                $sum += $coef * (int) $digits[$i];
            }
            return $sum % 11 % 10 === (int) $digits[9];
        }
        if ($len === 12) {
            $w1 = [7, 2, 4, 10, 3, 5, 9, 4, 6, 8];
            $w2 = [3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8];
            $s1 = 0;
            foreach ($w1 as $i => $coef) {
                $s1 += $coef * (int) $digits[$i];
            }
            $s2 = 0;
            foreach ($w2 as $i => $coef) {
                $s2 += $coef * (int) $digits[$i];
            }
            return $s1 % 11 % 10 === (int) $digits[10]
                && $s2 % 11 % 10 === (int) $digits[11];
        }
        return false;
    }

    /**
     * Контрольное число СНИЛС (Постановление Правительства РФ № 1015).
     */
    public static function snils(string $digits): bool
    {
        $digits = preg_replace('/[\s-]/', '', $digits) ?? '';
        if (!preg_match('/^\d{11}$/', $digits)) {
            return false;
        }
        $sum = 0;
        for ($i = 0; $i < 9; $i++) {
            $sum += (9 - $i) * (int) $digits[$i];
        }
        $ctrl = (int) substr($digits, 9, 2);
        if ($sum < 100) {
            return $sum === $ctrl;
        }
        if ($sum === 100 || $sum === 101) {
            return $ctrl === 0;
        }
        return $sum % 101 === $ctrl || ($sum % 101 === 100 && $ctrl === 0);
    }
}
