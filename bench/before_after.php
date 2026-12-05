<?php

declare(strict_types=1);

/**
 * Тест «до/после» (глава 4): сравнение обычного логирования и LogShield.
 *
 * ДО    — типовое логирование в файл без защиты (fwrite в открытый
 *         дескриптор с блокировкой), как это делает Monolog StreamHandler
 *         или single-канал Laravel.
 * ПОСЛЕ — то же логирование через конвейер LogShield:
 *         sync  — детекция + маскирование + AES-256-GCM + HMAC в потоке;
 *         async — в потоке запроса только фаза 1 (детекция + маскирование),
 *                 фаза 2 (AES + HMAC + запись) выполняется батчем отдельно
 *                 (в реальном приложении — в shutdown-функции / воркере).
 *
 * Измеряется: время (мкс/запись), пропускная способность (записей/с),
 * пиковая память процесса, размер журнала на диске.
 *
 * Запуск: php bench/before_after.php
 */
require __DIR__ . '/../tests/autoload.php';

use LogShield\Config;
use LogShield\LogShield;
use LogShield\Log\Record;

const N = 20000;
const LINE = 'Payment processed for order %d: card 5500005555555559, email client@example.com, token sk-proj-abcdefgh1234567890';

@mkdir('/tmp/ls-bench');
array_map('unlink', glob('/tmp/ls-bench/anchors_*.json') ?: []);
array_map(static function (string $d): void {
    if (is_dir($d)) {
        array_map('unlink', glob($d . '/*') ?: []);
        rmdir($d);
    }
}, glob('/tmp/ls-bench/state_*') ?: []);

/**
 * Прогон с замером времени и памяти.
 *
 * @param string   $name подпись сценария
 * @param callable $fn   callable(int $i): void — одна итерация
 * @param int      $n    число итераций
 *
 * @return array{name: string, us_per_rec: float, recs_per_s: float, mem_delta_kb: float}
 */
function scenario(string $name, callable $fn, int $n): array
{
    // Прогрев (автозагрузка, первый openssl-контекст, файловые кеши)
    for ($i = 0; $i < 200; $i++) {
        $fn($i);
    }

    $m0 = memory_get_usage();
    $t0 = hrtime(true);
    for ($i = 0; $i < $n; $i++) {
        $fn($i);
    }
    $dt = (hrtime(true) - $t0) / 1e3; // мкс

    return [
        'name'         => $name,
        'us_per_rec'   => $dt / $n,
        'recs_per_s'   => $n / ($dt / 1e6),
        'mem_delta_kb' => (memory_get_usage() - $m0) / 1024,
    ];
}

$base = [
    'key_backend' => 'software',
    'key_backend_config' => ['master_key' => 'bench-master-key-000'],
    'log_file'    => '',
    'anchor_file'  => '',
];

// ─── ДО: обычное логирование в файл ───────────────────────────────
@unlink('/tmp/ls-bench/plain.log');
$plainLog = fopen('/tmp/ls-bench/plain.log', 'ab');
$before = scenario('ДО: файловый журнал без защиты', function (int $i) use ($plainLog): void {
    fwrite($plainLog, sprintf('[%s] INFO app: ' . LINE . PHP_EOL, date('Y-m-d H:i:s'), $i));
}, N);
fclose($plainLog);
$beforeBytes = (int) @filesize('/tmp/ls-bench/plain.log');

// ─── ПОСЛЕ (sync): полный конвейер в потоке ───────────────────────
@unlink('/tmp/ls-bench/shield_sync.log');
$sync = new LogShield(
    Config::fromArray([
        'mode' => 'sync',
        'log_file' => '/tmp/ls-bench/shield_sync.log',
        'anchor_file' => '/tmp/ls-bench/anchors_sync.json',
    ] + $base),
    '/tmp/ls-bench/state_sync'
);
$afterSync = scenario('ПОСЛЕ (sync): полный конвейер в потоке', function (int $i) use ($sync): void {
    $sync->process(new Record('info', sprintf(LINE, $i), [], 'app'));
}, N);
$afterSyncBytes = (int) @filesize('/tmp/ls-bench/shield_sync.log');

// ─── ПОСЛЕ (async): фаза 1 в потоке, фаза 2 — батчем отдельно ─────
@unlink('/tmp/ls-bench/shield_async.log');
$async = new LogShield(
    Config::fromArray([
        'mode' => 'async',
        'batch_size' => 60000,         // фаза 2 исключена из цикла (прогрев 200 + N)
        'log_file' => '/tmp/ls-bench/shield_async.log',
        'anchor_file' => '/tmp/ls-bench/anchors_async.json',
    ] + $base),
    '/tmp/ls-bench/state_async'
);
$afterAsync = scenario('ПОСЛЕ (async): фаза 1 в потоке запроса', function (int $i) use ($async): void {
    $async->process(new Record('info', sprintf(LINE, $i), [], 'app'));
}, N);

// Фаза 2 — фоновая (в реальном приложении: shutdown / воркер)
$t0 = hrtime(true);
$async->flush();
$phase2Us = (hrtime(true) - $t0) / 1e3;
$afterAsyncBytes = (int) @filesize('/tmp/ls-bench/shield_async.log');

// ─── Отчёт ────────────────────────────────────────────────────────
printf("Тест «до/после» (%s записей, PHP %s)%s", number_format(N, 0, '', ' '), PHP_VERSION, PHP_EOL);
echo str_repeat('─', 92), PHP_EOL;
printf("%-44s %12s %14s %12s%s", 'Сценарий', 'мкс/запись', 'записей/с', 'Δmem KB', PHP_EOL);
echo str_repeat('─', 92), PHP_EOL;
printf("%-44s %12.2f %14.0f %12.1f%s", $before['name'], $before['us_per_rec'], $before['recs_per_s'], $before['mem_delta_kb'], PHP_EOL);
printf("%-44s %12.2f %14.0f %12.1f%s", $afterSync['name'], $afterSync['us_per_rec'], $afterSync['recs_per_s'], $afterSync['mem_delta_kb'], PHP_EOL);
printf("%-44s %12.2f %14.0f %12.1f%s", $afterAsync['name'], $afterAsync['us_per_rec'], $afterAsync['recs_per_s'], $afterAsync['mem_delta_kb'], PHP_EOL);
echo str_repeat('─', 92), PHP_EOL;

$ovSync  = ($afterSync['us_per_rec'] / $before['us_per_rec'] - 1) * 100;
$ovAsync = ($afterAsync['us_per_rec'] / $before['us_per_rec'] - 1) * 100;
printf("Оверхед в потоке запроса против «ДО»: sync %+.0f%%, async %+.0f%%%s", $ovSync, $ovAsync, PHP_EOL);
printf(
    "Фаза 2 (фоновая): %.1f мс на батч %d записей (%.2f мкс/запись, вне потока запроса)%s",
    $phase2Us / 1e3, N, $phase2Us / N, PHP_EOL
);
printf("Бюджет детекции: 2000 мкс/запись; фактическая фаза 1: %.2f мкс (запас ×%.0f)%s", $afterAsync['us_per_rec'], 2000 / $afterAsync['us_per_rec'], PHP_EOL);
printf(
    "Размер журнала: ДО %s КБ → ПОСЛЕ %s КБ (×%.2f: шифрование + HMAC-мета)%s",
    number_format($beforeBytes / 1024, 1), number_format($afterAsyncBytes / 1024, 1),
    $afterAsyncBytes / max(1, $beforeBytes), PHP_EOL
);
printf(
    "Память процесса (прирост за цикл): ДО %+.1f КБ → ПОСЛЕ async %+.1f КБ%s",
    $before['mem_delta_kb'], $afterAsync['mem_delta_kb'], PHP_EOL
);
$perRec = $afterAsync['mem_delta_kb'] * 1024 / (N + 200);
printf(
    "Буфер фазы 1: ~%d Б/запись; при batch_size=200 (по умолчанию) память ограничена ~%d КБ%s",
    (int) $perRec, (int) ($perRec * 200 / 1024), PHP_EOL
);
