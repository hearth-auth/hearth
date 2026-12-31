<?php

namespace Hearth\Generated\Admin\Model;

use Hearth\Generated\Admin\Runtime\AdditionalAndPatternProperties;
use Hearth\Generated\Admin\Runtime\AdditionalPropertiesInterface;
class CreateCrossRealmPolicyRequest implements AdditionalPropertiesInterface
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
     * The system realm, `00000000-0000-0000-0000-000000000000`; another realm is refused
     *
     * @var string|null
     */
    protected $sourceRealmId;
    /**
     * @var list<string>|null
     */
    protected $allowedCapabilities;
    /**
     * @var int|null
     */
    protected $expiresInSecs;
    /**
     * The system realm, `00000000-0000-0000-0000-000000000000`; another realm is refused
     *
     * @return string|null
     */
    public function getSourceRealmId(): ?string
    {
        return $this->sourceRealmId;
    }
    /**
     * The system realm, `00000000-0000-0000-0000-000000000000`; another realm is refused
     *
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
     * @return int|null
     */
    public function getExpiresInSecs(): ?int
    {
        return $this->expiresInSecs;
    }
    /**
     * @param int|null $expiresInSecs
     *
     * @return self
     */
    public function setExpiresInSecs(?int $expiresInSecs): self
    {
        $this->initialized['expiresInSecs'] = true;
        $this->expiresInSecs = $expiresInSecs;
        return $this;
    }
    public function definedProperties(): array
    {
        return ['sourceRealmId' => ['source_realm_id', 'getSourceRealmId', 'setSourceRealmId'], 'allowedCapabilities' => ['allowed_capabilities', 'getAllowedCapabilities', 'setAllowedCapabilities'], 'expiresInSecs' => ['expires_in_secs', 'getExpiresInSecs', 'setExpiresInSecs']];
    }
}