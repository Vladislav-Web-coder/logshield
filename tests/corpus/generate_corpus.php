<?php

declare(strict_types=1);

/**
 * Генерация тестового корпуса логов (глава 4, экспериментальная часть).
 *
 * Корпус: типовые записи веб-приложения с размеченными сущностями
 * (TP-секреты) и чистыми записями (негативные примеры).
 * Формат: {text, secrets: [...], category}
 */
require __DIR__ . '/../autoload.php';

$corpus = [
    // --- HTTP-запросы ---
    ['category' => 'http', 'text' => 'GET /api/v1/orders 200 45ms ip=203.0.113.45 ua=Mozilla/5.0', 'secrets' => []],
    ['category' => 'http', 'text' => 'POST /api/v1/login 401 12ms user=ivan.petrov@example.com', 'secrets' => ['ivan.petrov@example.com']],
    ['category' => 'http', 'text' => 'Authorization: Bearer ya29.a0AfH6SMBdXyZq_ExampleToken123456 granted', 'secrets' => ['Authorization: Bearer ya29.a0AfH6SMBdXyZq_ExampleToken123456']],

    // --- Аутентификация ---
    ['category' => 'auth', 'text' => 'Успешный вход пользователя ivan@example.com с устройства Android', 'secrets' => ['ivan@example.com']],
    ['category' => 'auth', 'text' => 'Ошибка входа: login=admin password=SuperSecret2024! attempt 3', 'secrets' => ['password=SuperSecret2024!']],
    ['category' => 'auth', 'text' => 'JWT выдан: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc123defGHIjklMNOpqrsTUV', 'secrets' => ['eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc123defGHIjklMNOpqrsTUV']],
    ['category' => 'auth', 'text' => 'Сессия обновлена refresh_token=dRf9xKq2LmN4pQ7sT8vW3yZ6aB1cD5eF', 'secrets' => ['refresh_token=dRf9xKq2LmN4pQ7sT8vW3yZ6aB1cD5eF']],

    // --- Платежи ---
    ['category' => 'payment', 'text' => 'Платёж по карте 5500005555555559 на сумму 1500 руб. подтверждён', 'secrets' => ['5500005555555559']],
    ['category' => 'payment', 'text' => 'Транзакция declined: card 5500005555555559 cvv 123, причина insufficient funds', 'secrets' => ['5500005555555559', 'cvv 123']],
    ['category' => 'payment', 'text' => 'Списание 2500 руб. с карты 4111111111111111, заказ #45829', 'secrets' => ['4111111111111111']],
    ['category' => 'payment', 'text' => 'Возмещение платежа 9900 руб. на счёт клиента выполнено', 'secrets' => []],

    // --- Персональные данные ---
    ['category' => 'pdn', 'text' => 'Новый клиент: ИНН 7727262932, СНИЛС 112-233-445 95', 'secrets' => ['7727262932', '112-233-445 95']],
    ['category' => 'pdn', 'text' => 'Телефон для связи: +7 912 345-67-89, предпочтительное время после 18:00', 'secrets' => ['+7 912 345-67-89']],
    ['category' => 'pdn', 'text' => 'email клиента: maria.smirnova@corp.example.ru подтверждён', 'secrets' => ['maria.smirnova@corp.example.ru']],
    ['category' => 'pdn', 'text' => 'Заказ доставлен, клиент удовлетворён, отзыв 5 звёзд', 'secrets' => []],

    // --- Ошибки/stacktrace (негативные примеры) ---
    ['category' => 'error', 'text' => 'PDOException: SQLSTATE[42S02] Base table or view not found in /var/www/app/src/Db.php:142', 'secrets' => []],
    ['category' => 'error', 'text' => 'Warning: Undefined array key 2 in /var/www/app/src/Controller.php on line 87', 'secrets' => []],
    ['category' => 'error', 'text' => 'cURL error 28: Connection timed out after 5000 milliseconds; retries=3', 'secrets' => []],
    ['category' => 'error', 'text' => 'Connection refused to 10.0.4.12:5432 (database)', 'secrets' => []],

    // --- Ошибки с секретами (типовая утечка) ---
    ['category' => 'leak', 'text' => 'DSN connection failed: mysql://app_user:S3cr3tP@ss@10.0.4.12:3306/shop', 'secrets' => ['mysql://app_user:S3cr3tP@ss@10.0.4.12:3306/shop']],
    ['category' => 'leak', 'text' => 'HTTP 401 from upstream: Authorization: Basic dXNlcjpwYXNzd29yZA== retrying', 'secrets' => ['Authorization: Basic dXNlcjpwYXNzd29yZA==']],

    // --- API-ключи ---
    ['category' => 'keys', 'text' => 'Вызов внешнего API с ключом sk-AbCdEf123456789012345678', 'secrets' => ['sk-AbCdEf123456789012345678']],
    ['category' => 'keys', 'text' => 'Deploy token ghp_16C7e42F292c6912E7710c838347Ae178B4a updated', 'secrets' => ['ghp_16C7e42F292c6912E7710c838347Ae178B4a']],

    // --- Сгенерированные токены (L3) ---
    ['category' => 'token', 'text' => 'password reset token: f7K9xQ2mZ4pL8vN3wR6tY1u', 'secrets' => ['f7K9xQ2mZ4pL8vN3wR6tY1u']],
    ['category' => 'token', 'text' => 'Ссылка восстановления: /reset?t=8jF2kQ9wE4rT6yU1iO5pA0', 'secrets' => ['8jF2kQ9wE4rT6yU1iO5pA0']],

    // --- Обычная активность (негативные примеры) ---
    ['category' => 'normal', 'text' => 'Cache warmed in 2.4s, keys: 1024, hit rate 87.3%', 'secrets' => []],
    ['category' => 'normal', 'text' => 'Consumer lag: group=orders partition=2 lag=142 messages', 'secrets' => []],
    ['category' => 'normal', 'text' => 'Backfill completed: 1543 rows, 0 errors, 12.7 seconds', 'secrets' => []],
];

file_put_contents(
    __DIR__ . '/corpus.json',
    json_encode($corpus, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) . "\n"
);
echo 'Corpus written: ' . count($corpus) . " cases\n";