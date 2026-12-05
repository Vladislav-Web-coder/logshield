<?php

declare(strict_types=1);

namespace LogShield\Integrity;

/**
 * Верификатор журналов: проверяет пер-узловые HMAC-цепочки.
 *
 * Сценарий использования (глава 4, демонстрация целостности):
 * после компрометации узла оператор запускает верификатор —
 * он восстанавливает цепочку каждого узла от нулевого хеша,
 * сверяет её с якорями внешнего хранилища и локализует
 * первую изменённую запись.
 *
 * Ключ цепочки узла — производный от DEK ключ (HKDF-подобно):
 *   K_node = HMAC-SHA256(DEK, 'chain|' || node_id)
 * что воспроизводимо на стороне аудита при доступе к тому же
 * бэкенду ключей и обёрнутому DEK (хранится рядом с журналом).
 */
final class Verifier
{
    /** @param \Closure(string $node): string $chainKeyFactory */
    public function __construct(
        private readonly \Closure $chainKeyFactory,
    ) {
    }

    public static function withDek(string $dek): self
    {
        return new self(
            static fn (string $node): string => hash_hmac('sha256', 'chain|' . $node, $dek, true)
        );
    }

    /**
     * Проверить записи журнала.
     *
     * @param array $records записи в порядке следования; каждая должна
     *                       содержать поля целостности node, seq, h
     *                       и каноничную сериализацию записи record
     *                       (байт-в-байт как при подписании).
     * @param AnchorStore|null $anchors внешние якоря; если заданы,
     *                       проверяется и отсутствие усечения журнала.
     * @return array{ok: bool, checked: int, firstBadSeq: ?int,
     *               anchorOk: ?bool, reason: ?string, nodes: array}
     */
    public function verify(
        array $records,
        ?AnchorStore $anchors = null,
        ?string $nodeFilter = null,
    ): array {
        $chains = [];       // node => prev hash (binary)
        $seqs = [];        // node => last seq
        $roots = [];       // node => last verified h (b64)
        $checked = 0;
        $firstBad = null;
        $reason = null;

        foreach ($records as $rec) {
            $node = (string) ($rec['node'] ?? '?');
            if ($nodeFilter !== null && $node !== $nodeFilter) {
                continue;
            }
            $seq = (int) ($rec['seq'] ?? 0);
            $h = (string) ($rec['h'] ?? '');
            $payload = (string) ($rec['record'] ?? '');

            if (!isset($chains[$node])) {
                $chains[$node] = HmacChain::GENESIS;
                $seqs[$node] = 0;
                $roots[$node] = base64_encode(HmacChain::GENESIS);
            }

            $expectedSeq = $seqs[$node] + 1;
            if ($seq !== $expectedSeq) {
                $firstBad ??= $seq;
                $reason ??= sprintf(
                    'нарушение нумерации узла %s: ожидалась seq=%d, получена seq=%d (удаление или вставка записей)',
                    $node,
                    $expectedSeq,
                    $seq
                );
                // Пересинхронизируемся на предъявленный хеш, чтобы
                // локализовать и последующие нарушения.
                $chains[$node] = base64_decode($h, true) ?: str_repeat("\x00", 32);
                $seqs[$node] = $seq;
                $roots[$node] = $h;
                continue;
            }

            $calc = base64_encode(hash_hmac(
                'sha256',
                $chains[$node] . '|' . $seq . '|' . $payload,
                ($this->chainKeyFactory)($node),
                true
            ));

            if ($calc !== $h) {
                $firstBad ??= $seq;
                $reason ??= sprintf(
                    'не сходится HMAC записи seq=%d узла %s — запись изменена после записи в журнал',
                    $seq,
                    $node
                );
                // Цепочка далее недостоверна; пересинхронизация
                $chains[$node] = base64_decode($h, true) ?: str_repeat("\x00", 32);
                $seqs[$node] = $seq;
                $roots[$node] = $h;
                continue;
            }

            $chains[$node] = base64_decode($h, true) ?: str_repeat("\x00", 32);
            $roots[$node] = $h;
            $seqs[$node] = $seq;
            $checked++;
        }

        // Сверка с якорями: журнал не может быть короче последнего якоря
        $anchorOk = null;
        if ($anchors !== null) {
            $anchorOk = true;
            foreach ($seqs as $node => $seq) {
                $a = $anchors->anchor($node);
                if ($a === null) {
                    $anchorOk = null;
                    continue;
                }
                if ($seq < $a['seq']) {
                    $anchorOk = false;
                    $reason ??= sprintf(
                        'усечение журнала узла %s: последний якорь seq=%d, в журнале только seq=%d (truncation attack)',
                        $node,
                        $a['seq'],
                        $seq
                    );
                }
            }
        }

        return [
            'ok' => $firstBad === null && $anchorOk !== false,
            'checked' => $checked,
            'firstBadSeq' => $firstBad,
            'anchorOk' => $anchorOk,
            'reason' => $reason,
            'nodes' => $roots,
        ];
    }

    /**
     * Сверка корня цепочки узла с якорем внешнего хранилища.
     */
    public function verifyRoot(AnchorStore $anchors, string $node, int $seq, string $rootB64): bool
    {
        $a = $anchors->anchor($node);
        return $a !== null && $a['seq'] === $seq && $a['root'] === $rootB64;
    }
}
