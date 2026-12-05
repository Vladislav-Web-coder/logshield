<?php

declare(strict_types=1);

namespace LogShield\Detection;

use LogShield\Config;

/**
 * Каскадная детекция: запускает уровни от дешёвых к дорогим,
 * контролирует бюджет времени и реализует fail-safe стратегию.
 *
 * Fail-closed по данным (не уложились в бюджет — маскируем запись
 * целиком), fail-open по логированию (сбой защиты не должен ронять
 * логирование приложения).
 */
final class Cascade
{
    private SignatureDetector $l1;
    private ContextDetector $l2;
    private EntropyDetector $l3;

    public function __construct(private readonly Config $config)
    {
        $this->l1 = new SignatureDetector($config);
        $this->l2 = new ContextDetector($config);
        $this->l3 = new EntropyDetector();
    }

    /**
     * Полный проход каскада по тексту.
     *
     * @param string $text сообщение + сериализованный контекст
     * @return array{found: array<string, DetectionResult>, budgetExceeded: bool}
     */
    public function run(string $text): array
    {
        $deadline = hrtime(true) + (int) ($this->config->detectionBudgetMs * 1e6);
        $found = [];

        if (in_array('signatures', $this->config->levels, true)) {
            $found = $this->merge($found, $this->l1->detect($text));
        }

        if (in_array('context', $this->config->levels, true)) {
            $found = $this->merge($found, $this->l2->detect($text));
        }

        if (in_array('entropy', $this->config->levels, true)
            && hrtime(true) < $deadline
        ) {
            $found = $this->merge($found, $this->l3->detect($text));
        }

        $exceeded = hrtime(true) > $deadline;

        return ['found' => $found, 'budgetExceeded' => $exceeded];
    }

    /**
     * Детекция значения из известного контекста (ключ массива $context).
     * Используется конвейером для массива контекста PSR-3.
     */
    public function detectContextValue(string $key, string $value): ?DetectionResult
    {
        return $this->l2->detectByFieldName($key, $value);
    }

    /**
     * Слияние результатов с разрешением конфликтов:
     * побеждает более сильное действие, при равенстве — более низкий уровень.
     *
     * @param array<string, DetectionResult> $into
     * @param array<string, DetectionResult> $new
     * @return array<string, DetectionResult>
     */
    private function merge(array $into, array $new): array
    {
        foreach ($new as $match => $res) {
            if (!isset($into[$match])
                || DetectionResult::actionPriority($res->action)
                > DetectionResult::actionPriority($into[$match]->action)
                || (DetectionResult::actionPriority($res->action)
                    === DetectionResult::actionPriority($into[$match]->action)
                    && $res->level < $into[$match]->level)
            ) {
                $into[$match] = $res;
            }
        }
        return $into;
    }
}
