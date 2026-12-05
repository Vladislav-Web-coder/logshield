<?php

declare(strict_types=1);

/**
 * Калибровка: валидные тестовые номера, порог энтропии,
 * веса логистической регрессии L3.
 */
require __DIR__ . '/../tests/autoload.php';

use LogShield\Support\Checksums;
use LogShield\Support\Entropy;

// 1. Валидная PAN по Луну
$pan = '427600';
while (!Checksums::luhn($pan)) {
    $pan = '427600' . str_pad((string) random_int(0, 9999999), 7, '0', STR_PAD_LEFT);
}
echo "PAN валидная: $pan\n";

// 2. Валидный ИНН 10 знаков
$base = '772726293';
for ($c = 0; $c <= 9; $c++) {
    $inn = $base . $c;
    if (Checksums::inn($inn)) {
        echo "ИНН валидный: $inn\n";
    }
}

// 3. СНИЛС валидный
for ($i = 100000000; $i < 100000200; $i++) {
    if (Checksums::snils((string) $i)) {
        echo "СНИЛС валидный: " . substr((string) $i, 0, 9) . ' ' . substr((string) $i, 9, 2) . "\n";
        break;
    }
}

// 4. Энтропия примеров
$examples = [
    'base64 токен' => 'aGVsbG8gd29ybGQgdGhpcyBpcyBhIHRva2Vu',
    'random hex'   => 'f7K9xQ2mZ4pL8vN3wR6tY1u',
    'random2'      => 'dRf9xKq2LmN4pQ7sT8vW3yZ6aB1cD5eF',
    'JWT header'   => 'eyJhbGciOiJIUzI1NiJ9',
    'текст RU'    => 'Пользователь авторизовался в системе успешно',
    'текст EN'    => 'user logged into the system successfully today',
    'SQL error'   => 'SQLSTATE[42S02] Base table or view not found',
    'SQL error2'   => 'PDOException Connection timed out after 5000 milliseconds',
    'путь'         => '/var/www/app/src/Controller.php on line 87',
    'URL'          => 'mysql://app_user:S3cr3tP@ss@10.0.4.12:3306/shop',
];
foreach ($examples as $name => $s) {
    printf("%-14s H=%.2f digits=%.2f\n", $name, Entropy::shannon($s), Entropy::digitRatio($s));
}

// 5. Текущий вердикт L3 на корпусе
$L3 = new \LogShield\Detection\EntropyDetector();
foreach (['f7K9xQ2mZ4pL8vN3wR6tY1u', 'dRf9xKq2LmN4pQ7sT8vW3yZ6aB1cD5eF', 'aGVsbG8gd29ybGQgdGhpcyBpcyBhIHRva2Vu'] as $t) {
    printf("P(secret) для %-36s = %.3f  detect=%s\n", $t, $L3->probSecret($t), json_encode(array_keys($L3->detect("token $t here"))));
}
foreach (['SQLSTATE[42S02]', 'Base', 'timed out after 5000 milliseconds', '/var/www/app/src/Controller.php'] as $t) {
    printf("P(secret) для %-40s = %.3f\n", $t, $L3->probSecret($t));
}
