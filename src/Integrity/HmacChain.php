<?php

declare(strict_types=1);

namespace LogShield\Integrity;

/**
 * Пер-узловая HMAC-цепочка журнала.
 *
 * h(n,i) = HMAC(K_node, h(n,i-1) || seq_i || record_i)
 *
 * - Каждый узел кластера ведёт СВОЮ цепочку (node_id + счётчик seq),
 *   поэтому репликация и конкурентная запись не ломают целостность;
 * - Подмена или удаление записи из середины меняет все последующие
 *   хеши — нарушение обнаруживается верификатором;
 * - Периодически публикуется ЯКОРЬ (root-хеш + счётчик) во внешнее
 *   хранилище: атакующий, скомпрометировавший контейнер, не может
 *   подделать хвост цепочки (truncation attack), не имея доступа
 *   к внешнему хранилищу якорей.
 */
final class HmacChain
{
    /** Genesis-хеш цепочки (32 нулевых байта, общий с верификатором) */
    public const GENESIS = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";

    private string $prev;
    private int $seq = 0;
    private int $sinceAnchor = 0;

    public function __construct(
        private readonly string $nodeId,
        private readonly string $key,
        private readonly AnchorStore $anchors,
        private readonly int $anchorInterval = 100,
        string $initialHash = self::GENESIS,
    ) {
        $this->prev = $initialHash;
        $this->anchors->initNode($nodeId, $initialHash);
    }

    /**
     * Добавить запись в цепочку. Возвращает запись с метаданными
     * целостности (без раскрытия ключа).
     *
     * @return array{node:string, seq:int, h:string} мета для заголовка записи
     */
    public function append(string $recordBytes): array
    {
        $this->seq++;
        $h = hash_hmac('sha256', $this->prev . '|' . $this->seq . '|' . $recordBytes, $this->key, true);
        $this->prev = $h;
        $this->sinceAnchor++;

        if ($this->anchorInterval > 0
            && $this->sinceAnchor >= $this->anchorInterval
        ) {
            $this->publishAnchor();
        }

        return [
            'node' => $this->nodeId,
            'seq' => $this->seq,
            'h' => base64_encode($h),
        ];
    }

    /**
     * Публикация якоря во внешнее хранилище.
     */
    public function publishAnchor(): void
    {
        $this->anchors->publish(
            $this->nodeId,
            $this->seq,
            base64_encode($this->prev)
        );
        $this->sinceAnchor = 0;
    }

    /**
     * Текущий root-хеш (для принудительного якоря, например
     * при завершении работы).
     */
    public function currentRoot(): string
    {
        return base64_encode($this->prev);
    }

    public function sequence(): int
    {
        return $this->seq;
    }

    public function nodeId(): string
    {
        return $this->nodeId;
    }
}
