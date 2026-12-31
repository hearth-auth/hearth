<?php

namespace Hearth\Generated\Admin\Model;

use Hearth\Generated\Admin\Runtime\AdditionalAndPatternProperties;
use Hearth\Generated\Admin\Runtime\AdditionalPropertiesInterface;
class AdminWebhooksGetResponse200 implements AdditionalPropertiesInterface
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
     * @var list<AdminWebhook>|null
     */
    protected $webhooks;
    /**
     * @return list<AdminWebhook>|null
     */
    public function getWebhooks(): ?array
    {
        return $this->webhooks;
    }
    /**
     * @param list<AdminWebhook>|null $webhooks
     *
     * @return self
     */
    public function setWebhooks(?array $webhooks): self
    {
        $this->initialized['webhooks'] = true;
        $this->webhooks = $webhooks;
        return $this;
    }
    public function definedProperties(): array
    {
        return ['webhooks' => ['webhooks', 'getWebhooks', 'setWebhooks']];
    }
}