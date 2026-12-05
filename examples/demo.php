<?php

declare(strict_types=1);

/**
 * Демонстрация 1: базовый конвейер защиты логов.
 *
 * Показывает: детекцию L1/L2/L3, маскирование, шифрование
 * AES-256-GCM, HMAC-цепочку и расшифровку аудитом.
 *
 * Запуск: php examples/demo.php
 */
require __DIR__ . '/../tests/autoload.php';

use LogShield\Config;
use LogShield\LogShield;
use LogShield\Log\Record;
use LogShield\Log\ShieldLogger;

@mkdir('/tmp/ls-demo');
@unlink('/tmp/ls-demo/app.log');
@unlink('/tmp/ls-demo/anchors.json');

echo "=== LogShield: демонстрация конвейера ===\n\n";

// 1. Конфигурация
$cfg = Config::fromArray([
    'log_file'          => '/tmp/ls-demo/app.log',
    'anchor_file'       => '/tmp/ls-demo/anchors.json',
    'node_id'           => 'web-1',
    'mode'              => 'sync',      // для наглядности; в проде — async
    'key_backend'       => 'software', // для демо; в проде — auto/tpm/vault
    'key_backend_config' => ['master_key' => 'demo-master-key'],
    'levels'            => ['signatures', 'context', 'entropy'],
]);
$shield = new LogShield($cfg, '/tmp/ls-demo/state');
$logger = new ShieldLogger($shield, 'demo');

// 2. Типовые записи веб-приложения с утечками
$logger->info('Оплата картой 5500005555555559 на сумму 1500 руб.');
$logger->info('Вход пользователя ivan@example.com', ['device' => 'Android']);
$logger->info('Авторизация: password=Str0ng!Secret2024, ip 203.0.113.45');
$logger->error('DSN failed: mysql://app:S3cr3tP@ss@db-host:3306/shop');
$logger->notice('Пользователь получил СНИЛС 112-233-445 95 в ответе API');
$logger->info('Обычная запись без секретов: заказ 45829 обработан за 120 мс');
$shield->flush();

// 3. Что лежит на диске (защищённый журнал)
echo "--- Файл журнала (зашифрован, запись 1 из 6) ---\n";
$lines = array_values(array_filter(explode("\n", (string) file_get_contents('/tmp/ls-demo/app.log'))));
echo substr($lines[0], 0, 120) . "...\n\n";

// 4. Прочитать журнал может только аудитор с ключом
echo "--- Расшифровка аудитом (первые 6 записей) ---\n";
foreach ($lines as $i => $line) {
    $d = json_decode($line, true);
    $body = $shield->crypto()->decrypt($d);
    $rec = json_decode($body, true);
    printf("%d. [%s] %s\n", $i + 1, $rec['lvl'], $rec['msg']);
}

// 5. Статистика защиты
echo "\n--- Статистика ---\n";
foreach ($shield->stats() as $k => $v) {
    printf("%-22s %d\n", $k, $v);
}

// 6. Якорь цепочки целостности
echo "\n--- Якорь HMAC-цепочки узла web-1 ---\n";
$a = $shield->anchors()->anchor('web-1');
printf("seq=%d root=%s...\n", $a['seq'], substr($a['root'], 0, 24));
