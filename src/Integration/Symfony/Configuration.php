<?php

declare(strict_types=1);

namespace LogShield\Integration\Symfony;

use Symfony\Component\Config\Definition\Builder\TreeBuilder;
use Symfony\Component\Config\Definition\ConfigurationInterface;
use Symfony\Component\Config\Definition\Builder\ArrayNodeDefinition;

/**
 * Конфигурация бандла Symfony (Semantic Config).
 *
 * Поддерживает Symfony 8.1 / 8.2 (актуальные производственные версии,
 * PHP >= 8.4; symfony/config + symfony/http-kernel). API Semantic Config
 * совместим и с линией 7.x (включая 7.3 LTS).
 * Валидирует config/packages/logshield.yaml и приводит к значениям по умолчанию.
 */
final class Configuration implements ConfigurationInterface
{
    /**
     * Дерево конфигурации бандла.
     *
     * @return TreeBuilder дерево с корнем logshield
     */
    public function getConfigTreeBuilder(): TreeBuilder
    {
        $builder = new TreeBuilder('logshield');
        /** @var ArrayNodeDefinition $root */
        $root = $builder->getRootNode();

        $root
            ->children()
                ->scalarNode('key_backend')->defaultValue('auto')->end()
                ->arrayNode('key_backend_config')->arrayPrototype()->variableEnd()->end()->end()
                ->arrayNode('levels')
                    ->enumPrototype()->values(['signatures', 'context', 'entropy'])->end()
                    ->defaultValue(['signatures', 'context'])
                ->end()
                ->enumNode('action')->values(['mask', 'hash', 'encrypt', 'drop'])->defaultValue('mask')->end()
                ->enumNode('mode')->values(['async', 'sync'])->defaultValue('async')->end()
                ->scalarNode('log_file')->defaultNull()->end()
                ->scalarNode('anchor_file')->defaultNull()->end()
                ->integerNode('anchor_interval')->defaultValue(100)->end()
                ->floatNode('detection_budget_ms')->defaultValue(2.0)->end()
                ->booleanNode('integrity')->defaultTrue()->end()
                ->scalarNode('node_id')->defaultValue('node-1')->end()
            ->end();

        return $builder;
    }
}
