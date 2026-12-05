<?php

declare(strict_types=1);

/**
 * Автозагрузчик для разработки/тестов (без composer).
 * PSR-4: LogShield\ => src/
 */
spl_autoload_register(static function (string $class): void {
    $prefix = 'LogShield\\';
    if (str_starts_with($class, $prefix)) {
        $rel = substr($class, strlen($prefix));
        $file = __DIR__ . '/../src/' . str_replace('\\', '/', $rel) . '.php';
        if (is_file($file)) {
            require $file;
        }
    }
});
