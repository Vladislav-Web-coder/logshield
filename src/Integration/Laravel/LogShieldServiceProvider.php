<?php

declare(strict_types=1);

namespace LogShield\Integration\Laravel;

use Illuminate\Support\ServiceProvider;
use LogShield\Config;
use LogShield\LogShield;
use LogShield\Integration\MonologHandler;
use Monolog\Logger;

/**
 * Провайдер Laravel 12.x / 13.x (Monolog 2/3).
 * Требования к PHP: >= 8.2 для Laravel 12, >= 8.3 для Laravel 13.
 * Совместим и с Laravel 11 (та же схема регистрации).
 *
 * Регистрирует синглтон LogShield (конфигурация — config/logshield.php)
 * и фабрику канала логирования 'logshield'.
 *
 * Установка:
 *   1. config/app.php → providers: LogShieldServiceProvider::class
 *      (начиная с Laravel 11 — метод register() в bootstrap/providers.php;
 *       схема неизменна для Laravel 12 и 13);
 *   2. config/logging.php:
 *        'channels' => [
 *            'logshield' => [
 *                'driver' => 'custom',
 *                'via'    => \LogShield\Integration\Laravel\LogShieldServiceProvider::channel(...),
 *            ],
 *        ];
 *   3. Log::channel('logshield')->info('...', $context);
 */
final class LogShieldServiceProvider extends ServiceProvider
{
    /**
     * Регистрация сервисов в контейнере.
     *
     * Читает config/logshield.php, создаёт синглтон LogShield.
     * Каталог состояния цепочки — storage/framework/logshield.
     *
     * @return void
     */
    public function register(): void
    {
        $this->app->singleton(LogShield::class, function ($app) {
            /** @var \Illuminate\Contracts\Config\Repository $config */
            $config = $app->make('config');

            return new LogShield(
                Config::fromArray((array) $config->get('logshield', [])),
                storage_path('framework/logshield')
            );
        });
    }

    /**
     * Фабрика канала логирования (custom driver, ключ 'via').
     *
     * Laravel передаёт массив конфигурации канала из config/logging.php;
     * экземпляр LogShield разрешается из контейнера через хелпер app().
     *
     * @param array{name?: string} $config конфигурация канала ('name' — имя канала)
     *
     * @return Logger Monolog-логгер, обёрнутый в LogShieldHandler
     */
    public static function channel(array $config): Logger
    {
        /** @var LogShield $shield */
        $shield = app(LogShield::class);

        return new Logger(
            $config['name'] ?? 'logshield',
            [new MonologHandler($shield)]
        );
    }
}
