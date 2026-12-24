<?php

namespace Hearth\Generated\Admin\Model;

use Hearth\Generated\Admin\Runtime\AdditionalAndPatternProperties;
use Hearth\Generated\Admin\Runtime\AdditionalPropertiesInterface;
class AdminRealmsIdMoveUsersPostBody implements AdditionalPropertiesInterface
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
     * The realm that gets the users
     *
     * @var string|null
     */
    protected $destination;
    /**
     * Leave the users in the source realm
     *
     * @var bool|null
     */
    protected $copy = false;
    /**
     * @var bool|null
     */
    protected $withoutOrganizations = false;
    /**
     * Go on without users whose address or ID exists in the destination realm, instead of refusing
     *
     * @var bool|null
     */
    protected $skipExisting = false;
    /**
     * `next` of the previous answer
     *
     * @var string|null
     */
    protected $after;
    /**
     * @var int|null
     */
    protected $limit = 100;
    /**
     * The realm that gets the users
     *
     * @return string|null
     */
    public function getDestination(): ?string
    {
        return $this->destination;
    }
    /**
     * The realm that gets the users
     *
     * @param string|null $destination
     *
     * @return self
     */
    public function setDestination(?string $destination): self
    {
        $this->initialized['destination'] = true;
        $this->destination = $destination;
        return $this;
    }
    /**
     * Leave the users in the source realm
     *
     * @return bool|null
     */
    public function getCopy(): ?bool
    {
        return $this->copy;
    }
    /**
     * Leave the users in the source realm
     *
     * @param bool|null $copy
     *
     * @return self
     */
    public function setCopy(?bool $copy): self
    {
        $this->initialized['copy'] = true;
        $this->copy = $copy;
        return $this;
    }
    /**
     * @return bool|null
     */
    public function getWithoutOrganizations(): ?bool
    {
        return $this->withoutOrganizations;
    }
    /**
     * @param bool|null $withoutOrganizations
     *
     * @return self
     */
    public function setWithoutOrganizations(?bool $withoutOrganizations): self
    {
        $this->initialized['withoutOrganizations'] = true;
        $this->withoutOrganizations = $withoutOrganizations;
        return $this;
    }
    /**
     * Go on without users whose address or ID exists in the destination realm, instead of refusing
     *
     * @return bool|null
     */
    public function getSkipExisting(): ?bool
    {
        return $this->skipExisting;
    }
    /**
     * Go on without users whose address or ID exists in the destination realm, instead of refusing
     *
     * @param bool|null $skipExisting
     *
     * @return self
     */
    public function setSkipExisting(?bool $skipExisting): self
    {
        $this->initialized['skipExisting'] = true;
        $this->skipExisting = $skipExisting;
        return $this;
    }
    /**
     * `next` of the previous answer
     *
     * @return string|null
     */
    public function getAfter(): ?string
    {
        return $this->after;
    }
    /**
     * `next` of the previous answer
     *
     * @param string|null $after
     *
     * @return self
     */
    public function setAfter(?string $after): self
    {
        $this->initialized['after'] = true;
        $this->after = $after;
        return $this;
    }
    /**
     * @return int|null
     */
    public function getLimit(): ?int
    {
        return $this->limit;
    }
    /**
     * @param int|null $limit
     *
     * @return self
     */
    public function setLimit(?int $limit): self
    {
        $this->initialized['limit'] = true;
        $this->limit = $limit;
        return $this;
    }
    public function definedProperties(): array
    {
        return ['destination' => ['destination', 'getDestination', 'setDestination'], 'copy' => ['copy', 'getCopy', 'setCopy'], 'withoutOrganizations' => ['without_organizations', 'getWithoutOrganizations', 'setWithoutOrganizations'], 'skipExisting' => ['skip_existing', 'getSkipExisting', 'setSkipExisting'], 'after' => ['after', 'getAfter', 'setAfter'], 'limit' => ['limit', 'getLimit', 'setLimit']];
    }
}