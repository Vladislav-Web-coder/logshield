<?php

declare(strict_types=1);

namespace LogShield\Integrity;

/**
 * Хранилище якорей HMAC-цепочек.
 *
 * Якорь = {node, seq, root_hash} во ВНЕШНЕМ (по отношению к защищаемому
 * журналу) хранилище. Реализация по умолчанию — отдельный файл/каталог
 * с правами 0600; в проде заменяется на объектное хранилище (S3),
 * syslog-сервер или отдельный узел (см. интерфейс — коллбек sink()).
 */
final class AnchorStore
{
    /** @var array<string, array{seq:int, root:string}> */
    private array $anchors = [];

    /** @var \Closure|null callable(string $node, int $seq, string $root): void */
    private $externalSink = null;

    public function __construct(private readonly ?string $file = null)
    {
        if ($file !== null && file_exists($file)) {
            $data = json_decode((string) file_get_contents($file), true);
            if (is_array($data)) {
                $this->anchors = $data;
            }
        }
    }

    /**
     * Внешний приёмник якорей (S3, syslog, удалённый сервер).
     *
     * @param \Closure(string, int, string): void $sink
     */
    public function setExternalSink(\Closure $sink): void
    {
        $this->externalSink = $sink;
    }

    public function initNode(string $node, string $initialHash): void
    {
        if (!isset($this->anchors[$node])) {
            $this->publish($node, 0, base64_encode($initialHash));
        }
    }

    public function publish(string $node, int $seq, string $root): void
    {
        $this->anchors[$node] = ['seq' => $seq, 'root' => $root];
        if ($this->externalSink !== null) {
            ($this->externalSink)($node, $seq, $root);
        }
        if ($this->file !== null) {
            file_put_contents(
                $this->file,
                json_encode($this->anchors, JSON_UNESCAPED_SLASHES),
                LOCK_EX
            );
            @chmod($this->file, 0600);
        }
    }

    /**
     * Последний известный якорь узла.
     *
     * @return array{seq:int, root:string}|null
     */
    public function anchor(string $node): ?array
    {
        return $this->anchors[$node] ?? null;
    }

    /**
     * Полный журнал якорей (для верификатора).
     *
     * @return array<string, array{seq:int, root:string}>
     */
    public function all(): array
    {
        return $this->anchors;
    }
}
