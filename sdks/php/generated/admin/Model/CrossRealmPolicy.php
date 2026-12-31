<?php

namespace Hearth\Generated\Admin\Model;

use Hearth\Generated\Admin\Runtime\AdditionalAndPatternProperties;
use Hearth\Generated\Admin\Runtime\AdditionalPropertiesInterface;
class CrossRealmPolicy implements AdditionalPropertiesInterface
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
    protected $policyId;
    /**
     * @var string|null
     */
    protected $targetRealmId;
    /**
     * @var string|null
     */
    protected $sourceRealmId;
    /**
     * @var list<string>|null
     */
    protected $allowedCapabilities;
    /**
     * Microseconds since the Unix epoch.
     *
     * @var int|null
     */
    protected $expiresAt;
    /**
     * Microseconds since the Unix epoch.
     *
     * @var int|null
     */
    protected $createdAt;
    /**
     * @return string|null
     */
    public function getPolicyId(): ?string
    {
        return $this->policyId;
    }
    /**
     * @param string|null $policyId
     *
     * @return self
     */
    public function setPolicyId(?string $policyId): self
    {
        $this->initialized['policyId'] = true;
        $this->policyId = $policyId;
        return $this;
    }
    /**
     * @return string|null
     */
    public function getTargetRealmId(): ?string
    {
        return $this->targetRealmId;
    }
    /**
     * @param string|null $targetRealmId
     *
     * @return self
     */
    public function setTargetRealmId(?string $targetRealmId): self
    {
        $this->initialized['targetRealmId'] = true;
        $this->targetRealmId = $targetRealmId;
        return $this;
    }
    /**
     * @return string|null
     */
    public function getSourceRealmId(): ?string
    {
        return $this->sourceRealmId;
    }
    /**
     * @param string|null $sourceRealmId
     *
     * @return self
     */
    public function setSourceRealmId(?string $sourceRealmId): self
    {
        $this->initialized['sourceRealmId'] = true;
        $this->sourceRealmId = $sourceRealmId;
        return $this;
    }
    /**
     * @return list<string>|null
     */
    public function getAllowedCapabilities(): ?array
    {
        return $this->allowedCapabilities;
    }
    /**
     * @param list<string>|null $allowedCapabilities
     *
     * @return self
     */
    public function setAllowedCapabilities(?array $allowedCapabilities): self
    {
        $this->initialized['allowedCapabilities'] = true;
        $this->allowedCapabilities = $allowedCapabilities;
        return $this;
    }
    /**
     * Microseconds since the Unix epoch.
     *
     * @return int|null
     */
    public function getExpiresAt(): ?int
    {
        return $this->expiresAt;
    }
    /**
     * Microseconds since the Unix epoch.
     *
     * @param int|null $expiresAt
     *
     * @return self
     */
    public function setExpiresAt(?int $expiresAt): self
    {
        $this->initialized['expiresAt'] = true;
        $this->expiresAt = $expiresAt;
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
    public function definedProperties(): array
    {
        return ['policyId' => ['policy_id', 'getPolicyId', 'setPolicyId'], 'targetRealmId' => ['target_realm_id', 'getTargetRealmId', 'setTargetRealmId'], 'sourceRealmId' => ['source_realm_id', 'getSourceRealmId', 'setSourceRealmId'], 'allowedCapabilities' => ['allowed_capabilities', 'getAllowedCapabilities', 'setAllowedCapabilities'], 'expiresAt' => ['expires_at', 'getExpiresAt', 'setExpiresAt'], 'createdAt' => ['created_at', 'getCreatedAt', 'setCreatedAt']];
    }
}