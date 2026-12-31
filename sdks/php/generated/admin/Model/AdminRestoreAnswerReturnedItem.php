<?php

namespace Hearth\Generated\Admin\Model;

use Hearth\Generated\Admin\Runtime\AdditionalAndPatternProperties;
use Hearth\Generated\Admin\Runtime\AdditionalPropertiesInterface;
class AdminRestoreAnswerReturnedItem implements AdditionalPropertiesInterface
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
    protected $realm;
    /**
     * @var string|null
     */
    protected $entityType;
    /**
     * @var string|null
     */
    protected $identifier;
    /**
     * @return string|null
     */
    public function getRealm(): ?string
    {
        return $this->realm;
    }
    /**
     * @param string|null $realm
     *
     * @return self
     */
    public function setRealm(?string $realm): self
    {
        $this->initialized['realm'] = true;
        $this->realm = $realm;
        return $this;
    }
    /**
     * @return string|null
     */
    public function getEntityType(): ?string
    {
        return $this->entityType;
    }
    /**
     * @param string|null $entityType
     *
     * @return self
     */
    public function setEntityType(?string $entityType): self
    {
        $this->initialized['entityType'] = true;
        $this->entityType = $entityType;
        return $this;
    }
    /**
     * @return string|null
     */
    public function getIdentifier(): ?string
    {
        return $this->identifier;
    }
    /**
     * @param string|null $identifier
     *
     * @return self
     */
    public function setIdentifier(?string $identifier): self
    {
        $this->initialized['identifier'] = true;
        $this->identifier = $identifier;
        return $this;
    }
    public function definedProperties(): array
    {
        return ['realm' => ['realm', 'getRealm', 'setRealm'], 'entityType' => ['entity_type', 'getEntityType', 'setEntityType'], 'identifier' => ['identifier', 'getIdentifier', 'setIdentifier']];
    }
}