<?php

declare(strict_types=1);

/**
 * Тестовый раннер LogShield (без внешних зависимостей).
 *
 * Запуск: php tests/run.php
 */
require __DIR__ . '/autoload.php';

use LogShield\Config;
use LogShield\Detection\Cascade;
use LogShield\Detection\EntropyDetector;
use LogShield\Integrity\AnchorStore;
use LogShield\Integrity\HmacChain;
use LogShield\Integrity\Verifier;
use LogShield\LogShield;
use LogShield\Log\Record;
use LogShield\Support\Checksums;
use LogShield\Support\Entropy;

$pass = 0;
$fail = 0;
$failures = [];

function check(string $name, bool $cond): void
{
    global $pass, $fail, $failures;
    if ($cond) {
        $pass++;
    } else {
        $fail++;
        $failures[] = $name;
    }
    printf("%s %s\n", $cond ? ' [OK] ' : '[FAIL]', $name);
}

// ---------- Контрольные суммы ----------
check('Лун: валидная карта', Checksums::luhn('5500005555555559') && Checksums::luhn('4111111111111111'));
check('Лун: невалидная', !Checksums::luhn('4539147257950571'));
check('ИНН: валидный 10-значный', Checksums::inn('7727262932'));
check('ИНН: невалидный', !Checksums::inn('7727262933'));
check('СНИЛС: валидный', Checksums::snils('112-233-445 95'));
check('СНИЛС: невалидный', !Checksums::snils('112-233-445 96'));

// ---------- Энтропия ----------
$tok = 'aGVsbG8gd29ybGQgdGhpcyBpcyBhIHRva2Vu';
$txt = 'user logged into the system successfully today';
check(
    'Энтропия: токен > текста',
    Entropy::shannon($tok) > Entropy::shannon($txt)
);
check('Энтропия: base64 в диапазоне 4.0-6.5', (function () use ($tok) {
    $h = Entropy::shannon($tok);
    return $h > 4.0 && $h < 6.5;
})());

// ---------- Уровень L1 ----------
$config = Config::default();
$config->levels = ['signatures'];
$cascade = new Cascade($config);

$r = $cascade->run('Оплата картой 5500005555555559 прошла успешно');
check('L1: PAN с Луном обнаружен', isset($r['found']['5500005555555559']));

$r = $cascade->run('Заказ 4539147257950570 отклонён');
check('L1: случайное 16-значное число НЕ распознано (контрольная сумма)', empty($r['found']['4539147257950570']));

$r = $cascade->run('email ivan.petrov@example.com и телефон +7 912 345-67-89');
check('L1: email найден', isset($r['found']['ivan.petrov@example.com']));
check('L1: телефон найден', isset($r['found']['+7 912 345-67-89']));

$jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U';
$r = $cascade->run("auth token $jwt expires");
check('L1: JWT найден', isset($r['found'][$jwt]));

$r = $cascade->run('user api_key=sk-AbCdEf12345678901234 called endpoint');
check('L1: API-ключ по префиксу', isset($r['found']['sk-AbCdEf12345678901234']));

$r = $cascade->run('cvv: 123 подтверждён банком');
check('L1: CVV найден с drop-действием', isset($r['found']['cvv: 123']) && $r['found']['cvv: 123']->action === 'drop');

// ---------- Уровень L2 ----------
$config->levels = ['context'];
$r = $cascade->run('Пользователь авторизовался password=Str0ng!Pass');
check('L2: password= в сообщении', isset($r['found']['password=Str0ng!Pass']));

$r = $cascade->run('Authorization: Bearer ya29.a0AfH6SMBd.example');
check('L2: заголовок Authorization', !empty($r['found']));

$v = $cascade->detectContextValue('api_key', 'verysecretvalue123');
check('L2: ключ массива контекста', $v !== null && $v->action === 'hash');

$v = $cascade->detectContextValue('user_id', '12345');
check('L2: нечувствительный ключ не срабатывает', $v === null);

// ---------- Уровень L3 ----------
$L3 = new EntropyDetector();
$secret = 'f7K9xQ2mZ4pL8vN3wR6tY1u';
$r = $L3->detect("login failed for token $secret");
check('L3: сгенерированный токен распознан', isset($r[$secret]));
$r = $L3->detect('user logged into the system successfully today');
check('L3: обычный текст не распознан', empty($r));

// ---------- Приоритеты действий ----------
use LogShield\Detection\DetectionResult;
check('Приоритет: drop > encrypt > mask > hash',
    DetectionResult::actionPriority('drop') > DetectionResult::actionPriority('encrypt')
    && DetectionResult::actionPriority('encrypt') > DetectionResult::actionPriority('mask')
    && DetectionResult::actionPriority('mask') > DetectionResult::actionPriority('hash')
);

// ---------- Полный конвейер: маскирование + шифрование + цепочка ----------
@mkdir('/tmp/ls-test');
@unlink('/tmp/ls-test/app.log');
@unlink('/tmp/ls-test/anchors.json');
@unlink('/tmp/ls-test/state/logshield.dek.wrapped');

$cfg = Config::fromArray([
    'log_file' => '/tmp/ls-test/app.log',
    'anchor_file' => '/tmp/ls-test/anchors.json',
    'node_id' => 'test-node',
    'mode' => 'sync',
    'key_backend' => 'software',
    'key_backend_config' => ['master_key' => 'test-master-key-123'],
    'levels' => ['signatures', 'context', 'entropy'],
]);
$shield = new LogShield($cfg, '/tmp/ls-test/state');

$shield->process(new Record('info', 'Оплата картой 5500005555555559 прошла', ['email' => 'ivan@example.com'], 'pay'));
$shield->process(new Record('info', 'Пользователь ivan авторизовался password=hunter2secret', [], 'auth'));
$shield->process(new Record('error', 'PDOException: SQLSTATE user=ivan host=db password=P@ssw0rd2024!', [], 'db'));

$lines = array_values(array_filter(explode("\n", (string) file_get_contents('/tmp/ls-test/app.log'))));
check('Конвейер: 3 записи записаны', count($lines) === 3);

$decoded = array_map(fn ($l) => json_decode($l, true), $lines);
check('Записи зашифрованы AES-256-GCM', $decoded[0]['alg'] === 'aes-256-gcm' && isset($decoded[0]['ct']));
check('Записи содержат мета цепочки', isset($decoded[0]['meta']['seq']) && $decoded[0]['meta']['seq'] === 1);

// Расшифровка обратно
$dec = $shield->crypto()->decrypt($decoded[0]);
check(
    'Расшифровка: карта замаскирована',
    !str_contains($dec, '5500005555555559') && str_contains($dec, '55************59')
);
$dec2 = $shield->crypto()->decrypt($decoded[1]);
check('Расшифровка: email в контексте замаскирован', !str_contains($dec2, 'ivan@example.com'));
$dec3 = $shield->crypto()->decrypt($decoded[2]);
check('Расшифровка: password= скрыт', !str_contains($dec3, 'P@ssw0rd2024'));
check('Расшифровка: осмысленный текст сохранён', str_contains($dec3, 'SQLSTATE'));

// ---------- Верификатор: целостный лог ----------
// Ключ цепочки верификатора = производный от DEK, как в конвейере:
// K_node = HMAC-SHA256(DEK, 'chain|' || node_id)
$verifier = new Verifier(
    fn (string $node): string => $shield->crypto()->chainKey($node)
);
$records = $decoded; // каждая строка: meta + envelope

// пересобираем payload: метаданные meta и envelope; тело для подписи —
// канонический JSON записи (воспроизводим persist(): line содержит
// meta + ct; тело = расшифрованный canon
$verifyRecs = [];
foreach ($decoded as $d) {
    $body = $shield->crypto()->decrypt($d);
    $verifyRecs[] = [
        'node' => $d['meta']['node'],
        'seq' => $d['meta']['seq'],
        'h' => $d['meta']['h'],
        'record' => $body,
    ];
}
$res = $verifier->verify($verifyRecs, new AnchorStore('/tmp/ls-test/anchors.json'));
check('Верификатор: целый журнал OK', $res['ok'] === true && $res['checked'] === 3);

// ---------- Верификатор: подмена записи ----------
// Подменяем осмысленный текст записи (секрет уже замаскирован при записи,
// но злоумышленник может править и обычный текст — например, заметать следы)
$verifyRecs[1]['record'] = str_replace(
    'Пользователь',
    'Администратор',
    (string) $verifyRecs[1]['record']
);
$res2 = $verifier->verify($verifyRecs, new AnchorStore('/tmp/ls-test/anchors.json'));
check('Верификатор: подмена записи обнаружена', $res2['ok'] === false && $res2['firstBadSeq'] === 2);

// ---------- Верификатор: удаление записи ----------
unset($verifyRecs[1]);
$verifyRecs = array_values($verifyRecs);
$res3 = $verifier->verify($verifyRecs, new AnchorStore('/tmp/ls-test/anchors.json'));
check('Верификатор: удаление записи обнаружено', $res3['ok'] === false);

// ---------- Тестовый корпус: precision/recall ----------
if (is_file(__DIR__ . '/corpus/corpus.json')) {
    $corpus = json_decode((string) file_get_contents(__DIR__ . '/corpus/corpus.json'), true);
    $tp = $fp = $fn = 0;
    $cfgC = Config::fromArray([
        'levels' => ['signatures', 'context', 'entropy'],
    ]);
    $cascadeC = new Cascade($cfgC);
    foreach ($corpus as $case) {
        $r = $cascadeC->run($case['text']);
        $detected = array_keys($r['found']);
        $expected = $case['secrets'];
        foreach ($expected as $e) {
            // Секрет считается найденным, если детектор выдал фрагмент,
            // входящий в секрет или содержащий его
            $hit = false;
            foreach ($detected as $d) {
                if (str_contains($e, (string) $d) || str_contains((string) $d, $e)) {
                    $hit = true;
                    break;
                }
            }
            $hit ? $tp++ : $fn++;
        }
        foreach ($detected as $d) {
            $isFp = true;
            foreach ($expected as $e) {
                if (str_contains($e, (string) $d) || str_contains((string) $d, $e)) {
                    $isFp = false;
                    break;
                }
            }
            if ($isFp) {
                $fp++;
                printf("  FP: %s\n", substr((string) $d, 0, 60));
            }
        }
    }
    $precision = $tp + $fp > 0 ? $tp / ($tp + $fp) : 1.0;
    $recall = $tp + $fn > 0 ? $tp / ($tp + $fn) : 1.0;
    $f1 = ($precision + $recall) > 0 ? 2 * $precision * $recall / ($precision + $recall) : 0;
    printf("\nКорпус: TP=%d FP=%d FN=%d  precision=%.3f recall=%.3f F1=%.3f\n", $tp, $fp, $fn, $precision, $recall, $f1);
    check('Корпус: recall >= 0.80', $recall >= 0.80);
    check('Корпус: precision >= 0.75', $precision >= 0.75);
}

printf("\nИтого: %d passed, %d failed\n", $pass, $fail);
if ($failures !== []) {
    echo "Провалены:\n  " . implode("\n  ", $failures) . "\n";
    exit(1);
}
exit(0);
