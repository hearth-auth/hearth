<?php

namespace Hearth\Generated\Admin\Model;

use Hearth\Generated\Admin\Runtime\AdditionalAndPatternProperties;
use Hearth\Generated\Admin\Runtime\AdditionalPropertiesInterface;
class AdminWebhooksIdDeliveriesGetResponse200 implements AdditionalPropertiesInterface
{
    use AdditionalAndPatternProperties;
    /**
     * @var array
     */
    protected $initialized = [];
    public function isInitialized($property): bool
    {
        return array_key_exists($property, $this->initialized);
    }
    /**
     * @var list<AdminWebhookDelivery>|null
     */
    protected $deliveries;
    /**
     * @return list<AdminWebhookDelivery>|null
     */
    public function getDeliveries(): ?array
    {
        return $this->deliveries;
    }
    /**
     * @param list<AdminWebhookDelivery>|null $deliveries
     *
     * @return self
     */
    public function setDeliveries(?array $deliveries): self
    {
        $this->initialized['deliveries'] = true;
        $this->deliveries = $deliveries;
        return $this;
    }
    public function definedProperties(): array
    {
        return ['deliveries' => ['deliveries', 'getDeliveries', 'setDeliveries']];
    }
}