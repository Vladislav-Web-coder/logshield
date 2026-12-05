<?php

declare(strict_types=1);

/**
 * Бенчмарк LogShield (глава 4, экспериментальная часть).
 *
 * Измеряет:
 *  1. Стоимость детекции (L1, L1+L2, L1+L2+L3) на запись;
 *  2. Стоимость шифрования AES-256-GCM (аппаратно AES-NI);
 *  3. Пропускную способность полного конвейера sync vs async;
 *  4. Время в потоке запроса (async-фаза 1).
 *
 * Запуск: php bench/benchmark.php
 */
require __DIR__ . '/../tests/autoload.php';

use LogShield\Config;
use LogShield\Detection\Cascade;
use LogShield\LogShield;
use LogShield\Log\Record;

const N = 20000;
@mkdir('/tmp/ls-bench');
@unlink('/tmp/ls-bench/app.log');
@unlink('/tmp/ls-bench/anchors.json');

function bench(string $name, callable $fn, int $n): float
{
    // прогрев
    $fn();
    $t = hrtime(true);
    for ($i = 0; $i < $n; $i++) {
        $fn();
    }
    $dt = (hrtime(true) - $t) / 1e3; // мкс
    $per = $dt / $n;
    printf("%-46s %8.2f мкс/запись  (%6.0f з/с)\n", $name, $per, 1e6 / $per);
    return $per;
}

// ---------- 1. Детекция ----------
echo "=== Детекция (время на запись, каскад) ===\n";
$msgs = [
    'Оплата картой 5500005555555559 на сумму 1500 руб. подтверждена оператором',
    'GET /api/v1/orders 200 45ms user-agent=Mozilla/5.0 cache=hit',
    'Ошибка входа: login=admin password=Str0ngPass2024! attempt 3 of 5',
    'PDOException: SQLSTATE[42S02] Base table or view not found in Db.php:142',
];

$mk = static fn (array $levels): Cascade => new Cascade(Config::fromArray(['levels' => $levels]));

$c1 = $mk(['signatures']);
$c2 = $mk(['signatures', 'context']);
$c3 = $mk(['signatures', 'context', 'entropy']);
$i = 0;
bench('L1 (сигнатуры: Лун, ИНН, СНИЛС, JWT)', function () use ($c1, $msgs, &$i) {
    $c1->run($msgs[$i++ % 4]);
}, N);
bench('L1+L2 (+контекст: key=value, заголовки)', function () use ($c2, $msgs, &$i) {
    $c2->run($msgs[$i++ % 4]);
}, N);
bench('L1+L2+L3 (+энтропия и мини-модель, opt-in)', function () use ($c3, $msgs, &$i) {
    $c3->run($msgs[$i++ % 4]);
}, N);

// ---------- 2. Шифрование AES-GCM ----------
echo "\n=== Шифрование AES-256-GCM (AES-NI через OpenSSL) ===\n";
$dek = random_bytes(32);
bench('AES-256-GCM, запись 256 байт', function () use ($dek) {
    $tag = '';
    openssl_encrypt(str_repeat('a', 256), 'aes-256-gcm', $dek, OPENSSL_RAW_DATA, str_repeat('i', 12), $tag);
}, 5000);
bench('SHA-256 HMAC (цепочка целостности)', function () use ($dek) {
    hash_hmac('sha256', str_repeat('h', 32) . '|123|payload', $dek, true);
}, 20000);

// ---------- 3. Полный конвейер ----------
echo "\n=== Полный конвейер (20000 записей) ===\n";
$mkShield = static function (string $mode) {
    @unlink('/tmp/ls-bench/app.log');
    @unlink('/tmp/ls-bench/anchors.json');
    @unlink('/tmp/ls-bench/state/logshield.dek.wrapped');
    return new LogShield(
        Config::fromArray([
            'log_file' => '/tmp/ls-bench/app.log',
            'anchor_file' => '/tmp/ls-bench/anchors.json',
            'node_id' => 'bench',
            'mode' => $mode,
            'batch_size' => PHP_INT_MAX, // фаза 2 отдельно, после цикла
            'key_backend' => 'software',
            'key_backend_config' => ['master_key' => 'bench-key'],
            'levels' => ['signatures', 'context'],
        ]),
        '/tmp/ls-bench/state'
    );
};

$records = [];
for ($i = 0; $i < N; $i++) {
    $records[] = new Record('info', $msgs[$i % 4], ['user_id' => $i], 'bench');
}

// sync: фазы 1+2 в потоке
$shield = $mkShield('sync');
$t = hrtime(true);
foreach ($records as $r) {
    $shield->process($r);
}
$dtSync = (hrtime(true) - $t) / 1e3;
printf("%-46s %8.2f мкс/запись  (%6.0f з/с)\n", 'sync-режим (детекция+маскирование+AES+HMAC)', $dtSync / N, 1e6 / ($dtSync / N));

// async: в потоке только фаза 1 (буфер без промежуточных сбросов)
$shield = $mkShield('async');
$shield->stats()['records']; // прогрев
$t = hrtime(true);
foreach ($records as $r) {
    $shield->process($r);
}
$dtPhase1 = (hrtime(true) - $t) / 1e3;
$t = hrtime(true);
$shield->flush();
$dtPhase2 = (hrtime(true) - $t) / 1e3;
printf("%-46s %8.2f мкс/запись  (%6.0f з/с)\n", 'async: фаза 1 в потоке запроса', $dtPhase1 / N, 1e6 / ($dtPhase1 / N));
printf("%-46s %8.2f мкс/запись (фоновая, вне потока запроса)\n", 'async: фаза 2 (AES + HMAC + файл)', $dtPhase2 / N);

// ---------- 4. Вывод ----------
echo "\n=== Вывод для главы 4 ===\n";
printf("Бюджет детекции по умолчанию:      2000.00 мкс (2.00 мс)\n");
printf("Фактическая детекция L1+L2:         ~%.0f мкс (запас ~%.0fx)\n", $dtPhase1 / N, 2000 / ($dtPhase1 / N));
printf("Оверхед async-конвейера в потоке:   %.2f мкс/запись\n", $dtPhase1 / N);
