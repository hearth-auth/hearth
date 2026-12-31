<?php

namespace Hearth\Generated\Admin\Model;

use Hearth\Generated\Admin\Runtime\AdditionalAndPatternProperties;
use Hearth\Generated\Admin\Runtime\AdditionalPropertiesInterface;
class AdminCreateWebhookRequest implements AdditionalPropertiesInterface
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
     * An address inside a private network is refused
     *
     * @var string|null
     */
    protected $url;
    /**
     * The key of the signature on each delivery
     *
     * @var string|null
     */
    protected $secret;
    /**
     * @var bool|null
     */
    protected $enabled = true;
    /**
     * The audit actions to send, such as `user_created`. An empty list sends all, except those of single tokens.
     *
     * @var list<string>|null
     */
    protected $eventFilters;
    /**
     * An address inside a private network is refused
     *
     * @return string|null
     */
    public function getUrl(): ?string
    {
        return $this->url;
    }
    /**
     * An address inside a private network is refused
     *
     * @param string|null $url
     *
     * @return self
     */
    public function setUrl(?string $url): self
    {
        $this->initialized['url'] = true;
        $this->url = $url;
        return $this;
    }
    /**
     * The key of the signature on each delivery
     *
     * @return string|null
     */
    public function getSecret(): ?string
    {
        return $this->secret;
    }
    /**
     * The key of the signature on each delivery
     *
     * @param string|null $secret
     *
     * @return self
     */
    public function setSecret(?string $secret): self
    {
        $this->initialized['secret'] = true;
        $this->secret = $secret;
        return $this;
    }
    /**
     * @return bool|null
     */
    public function getEnabled(): ?bool
    {
        return $this->enabled;
    }
    /**
     * @param bool|null $enabled
     *
     * @return self
     */
    public function setEnabled(?bool $enabled): self
    {
        $this->initialized['enabled'] = true;
        $this->enabled = $enabled;
        return $this;
    }
    /**
     * The audit actions to send, such as `user_created`. An empty list sends all, except those of single tokens.
     *
     * @return list<string>|null
     */
    public function getEventFilters(): ?array
    {
        return $this->eventFilters;
    }
    /**
     * The audit actions to send, such as `user_created`. An empty list sends all, except those of single tokens.
     *
     * @param list<string>|null $eventFilters
     *
     * @return self
     */
    public function setEventFilters(?array $eventFilters): self
    {
        $this->initialized['eventFilters'] = true;
        $this->eventFilters = $eventFilters;
        return $this;
    }
    public function definedProperties(): array
    {
        return ['url' => ['url', 'getUrl', 'setUrl'], 'secret' => ['secret', 'getSecret', 'setSecret'], 'enabled' => ['enabled', 'getEnabled', 'setEnabled'], 'eventFilters' => ['event_filters', 'getEventFilters', 'setEventFilters']];
    }
}