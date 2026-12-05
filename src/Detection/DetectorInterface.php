<?php

declare(strict_types=1);

namespace LogShield\Detection;

/**
 * Интерфейс уровня детекции.
 *
 * Детектор принимает текст (сообщение или сериализованный контекст)
 * и возвращает карту "найденный фрагмент => результат детекции".
 * Фрагменты далее заменяются действиями (маскирование и т.д.).
 */
interface DetectorInterface
{
    /**
     * Обработать текст и вернуть найденные фрагменты.
     *
     * @return array<string, DetectionResult> ключ — найденный фрагмент
     */
    public function detect(string $text): array;
}
