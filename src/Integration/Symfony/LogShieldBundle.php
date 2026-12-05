<?php

declare(strict_types=1);

namespace LogShield\Integration\Symfony;

use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\HttpKernel\Bundle\Bundle;

/**
 * Бандл Symfony: LogShieldBundle.
 *
 * Регистрирует сервис logshield.log_shield и Monolog-обработчик
 * (тег monolog.logger при наличии MonologBundle).
 *
 * config/packages/logshield.yaml:
 *   logshield:
 *     key_backend: auto
 *     levels: [signatures, context]
 *     log_file: '%kernel.logs_dir%/%kernel.environment%.shield.log'
 */
final class LogShieldBundle extends Bundle
{
    public function build(ContainerBuilder $container): void
    {
        $container->register('logshield.log_shield', \LogShield\LogShield::class)
            ->setArgument(0, new \Symfony\Component\DependencyInjection\Reference('logshield.config'))
            ->setArgument(1, '%kernel.logs_dir%/logshield-state');

        $container->register('logshield.config', \LogShield\Config::class)
            ->setFactory([\LogShield\Config::class, 'fromArray'])
            ->setArgument(0, '%logshield.config%');

        $container->setParameter('logshield.config', []);

        $container->register('logshield.monolog_handler', \LogShield\Integration\MonologHandler::class)
            ->setArgument(0, new \Symfony\Component\DependencyInjection\Reference('logshield.log_shield'))
            ->addTag('monolog.handler', ['channel' => 'app']);
    }
}
