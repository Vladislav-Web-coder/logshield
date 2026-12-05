<?php

declare(strict_types=1);

/**
 * Демонстрация 2: обнаружение подделки журнала.
 *
 * Сценарий: злоумышленник скомпрометировал сервер и правит
 * журнал (заметает следы). Верификатор с ключом аудита
 * обнаруживает подмену.
 *
 * Запуск: php examples/demo_tamper.php
 */
require __DIR__ . '/../tests/autoload.php';

use LogShield\Config;
use LogShield\Integrity\AnchorStore;
use LogShield\Integrity\Verifier;
use LogShield\LogShield;
use LogShield\Log\Record;

@mkdir('/tmp/ls-tamper');
@unlink('/tmp/ls-tamper/app.log');
@unlink('/tmp/ls-tamper/anchors.json');

echo "=== LogShield: демонстрация обнаружения подделки ===\n\n";

// 1. Приложение пишет защищённый журнал
$cfg = Config::fromArray([
    'log_file' => '/tmp/ls-tamper/app.log',
    'anchor_file' => '/tmp/ls-tamper/anchors.json',
    'node_id' => 'web-1',
    'mode' => 'sync',
    'key_backend' => 'software',
    'key_backend_config' => ['master_key' => 'audit-master-key'],
]);
$shield = new LogShield($cfg, '/tmp/ls-tamper/state');

foreach ([
    'Запись платежа на сумму 1500 руб.',
    'Пользователь ivan изменил пароль',
    'Администратор удалил учётную запись 45829',
    'Резервное копирование завершено',
] as $msg) {
    $shield->process(new Record('info', $msg, [], 'app'));
}
$shield->flush();

// 2. Загружаем журнал и проверяем целостность (аудит)
$load = static function (): array {
    $recs = [];
    foreach (array_filter(explode("\n", (string) file_get_contents('/tmp/ls-tamper/app.log'))) as $l) {
        $d = json_decode($l, true);
        $recs[] = ['node' => $d['meta']['node'], 'seq' => $d['meta']['seq'], 'h' => $d['meta']['h'], 'record' => null, 'raw' => $d];
    }
    return $recs;
};
$decryptAll = static function (array $recs, $shield): array {
    foreach ($recs as &$r) {
        $r['record'] = $shield->crypto()->decrypt($r['raw']);
    }
    return $recs;
};

$verifier = new Verifier(fn (string $n): string => $shield->crypto()->chainKey($n));
$recs = $decryptAll($load(), $shield);

echo "1) Проверка подлинного журнала:\n";
$res = $verifier->verify($recs, new AnchorStore('/tmp/ls-tamper/anchors.json'));
printf("   ok=%s, проверено записей: %d\n\n", $res['ok'] ? 'true' : 'false', $res['checked']);

// 3. Атакующий правит запись 2 ("изменил пароль" → "вошёл в систему")
$recs = $decryptAll($load(), $shield);
$recs[1]['record'] = str_replace('изменил пароль', 'вошёл в систему', (string) $recs[1]['record']);
echo "2) Подмена записи seq=2 ('изменил пароль' → 'вошёл в систему'):\n";
$res = $verifier->verify($recs, new AnchorStore('/tmp/ls-tamper/anchors.json'));
printf("   ok=%s, firstBadSeq=%s\n   причина: %s\n\n", $res['ok'] ? 'true' : 'false', (string) $res['firstBadSeq'], (string) $res['reason']);

// 4. Атакующий удаляет запись 3 (следы удаления учётки)
$recs = $decryptAll($load(), $shield);
unset($recs[2]);
$recs = array_values($recs);
echo "3) Удаление записи seq=3:\n";
$res = $verifier->verify($recs, new AnchorStore('/tmp/ls-tamper/anchors.json'));
printf("   ok=%s, firstBadSeq=%s\n   причина: %s\n\n", $res['ok'] ? 'true' : 'false', (string) $res['firstBadSeq'], (string) $res['reason']);

// 5. Атакующий обрезает журнал (truncation): последние 2 записи удалены,
//    но якорь во внешнем хранилище уже опубликован
$recs = $decryptAll($load(), $shield);
$recs = array_slice($recs, 0, 2);
echo "4) Усечение журнала до 2 записей (якорь seq=4 опубликован):\n";
$anchors = new AnchorStore('/tmp/ls-tamper/anchors.json');
$anchors->publish('web-1', 4, $recs === null ? '' : base64_encode(random_bytes(32))); // якорь после 4 записей
$res = $verifier->verify($recs, $anchors);
printf("   ok=%s\n   причина: %s\n", $res['ok'] ? 'true' : 'false', (string) $res['reason']);
