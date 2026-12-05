<?php

declare(strict_types=1);

namespace LogShield\KeyBackend;

/**
 * Интерфейс сменяемого корня доверия (envelope encryption).
 *
 * Бэкенд хранит МАСТЕР-ключ (или аппаратно защищает операции с ним)
 * и выполняет обёртку/развёртку DEK — ключа шифрования данных.
 * Мастер-ключ наружу не отдаётся (в аппаратных бэкендах), что
 * соответствует мере УКП приказа ФСТЭК №21.
 */
interface KeyBackendInterface
{
    /**
     * Обернуть DEK мастер-ключом (wrap). Возвращает opaque-блоб
     * для сохранения рядом с зашифрованными логами.
     */
    public function wrap(string $dek): string;

    /**
     * Развернуть DEK (unwrap). Только в этом месте появляется
     * доступ к DEK в открытом виде (кешируется конвейером).
     */
    public function unwrap(string $wrapped): string;

    /**
     * Идентификатор ключа бэкенда (для заголовка записи).
     */
    public function keyId(): string;

    /**
     * Проверка доступности бэкенда в текущем окружении.
     */
    public function isAvailable(): bool;
}
