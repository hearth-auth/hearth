<?php

namespace Hearth\Generated\Admin\Model;

use Hearth\Generated\Admin\Runtime\AdditionalAndPatternProperties;
use Hearth\Generated\Admin\Runtime\AdditionalPropertiesInterface;
class AdminWebhook implements AdditionalPropertiesInterface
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
     * @var string|null
     */
    protected $id;
    /**
     * @var string|null
     */
    protected $realmId;
    /**
     * @var string|null
     */
    protected $url;
    /**
     * @var string|null
     */
    protected $secret;
    /**
     * @var bool|null
     */
    protected $enabled;
    /**
     * The audit actions that are sent, such as `UserCreated`; a request writes the same action as `user_created`. An empty list sends all, except those of single tokens.
     *
     * @var list<string>|null
     */
    protected $eventFilters;
    /**
     * Microseconds since the Unix epoch.
     *
     * @var int|null
     */
    protected $createdAt;
    /**
     * Microseconds since the Unix epoch.
     *
     * @var int|null
     */
    protected $updatedAt;
    /**
     * @return string|null
     */
    public function getId(): ?string
    {
        return $this->id;
    }
    /**
     * @param string|null $id
     *
     * @return self
     */
    public function setId(?string $id): self
    {
        $this->initialized['id'] = true;
        $this->id = $id;
        return $this;
    }
    /**
     * @return string|null
     */
    public function getRealmId(): ?string
    {
        return $this->realmId;
    }
    /**
     * @param string|null $realmId
     *
     * @return self
     */
    public function setRealmId(?string $realmId): self
    {
        $this->initialized['realmId'] = true;
        $this->realmId = $realmId;
        return $this;
    }
    /**
     * @return string|null
     */
    public function getUrl(): ?string
    {
        return $this->url;
    }
    /**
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
     * @return string|null
     */
    public function getSecret(): ?string
    {
        return $this->secret;
    }
    /**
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
     * The audit actions that are sent, such as `UserCreated`; a request writes the same action as `user_created`. An empty list sends all, except those of single tokens.
     *
     * @return list<string>|null
     */
    public function getEventFilters(): ?array
    {
        return $this->eventFilters;
    }
    /**
     * The audit actions that are sent, such as `UserCreated`; a request writes the same action as `user_created`. An empty list sends all, except those of single tokens.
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
    /**
     * Microseconds since the Unix epoch.
     *
     * @return int|null
     */
    public function getCreatedAt(): ?int
    {
        return $this->createdAt;
    }
    /**
     * Microseconds since the Unix epoch.
     *
     * @param int|null $createdAt
     *
     * @return self
     */
    public function setCreatedAt(?int $createdAt): self
    {
        $this->initialized['createdAt'] = true;
        $this->createdAt = $createdAt;
        return $this;
    }
    /**
     * Microseconds since the Unix epoch.
     *
     * @return int|null
     */
    public function getUpdatedAt(): ?int
    {
        return $this->updatedAt;
    }
    /**
     * Microseconds since the Unix epoch.
     *
     * @param int|null $updatedAt
     *
     * @return self
     */
    public function setUpdatedAt(?int $updatedAt): self
    {
        $this->initialized['updatedAt'] = true;
        $this->updatedAt = $updatedAt;
        return $this;
    }
    public function definedProperties(): array
    {
        return ['id' => ['id', 'getId', 'setId'], 'realmId' => ['realm_id', 'getRealmId', 'setRealmId'], 'url' => ['url', 'getUrl', 'setUrl'], 'secret' => ['secret', 'getSecret', 'setSecret'], 'enabled' => ['enabled', 'getEnabled', 'setEnabled'], 'eventFilters' => ['event_filters', 'getEventFilters', 'setEventFilters'], 'createdAt' => ['created_at', 'getCreatedAt', 'setCreatedAt'], 'updatedAt' => ['updated_at', 'getUpdatedAt', 'setUpdatedAt']];
    }
}