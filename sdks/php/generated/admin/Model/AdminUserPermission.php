<?php

namespace Hearth\Generated\Admin\Model;

use Hearth\Generated\Admin\Runtime\AdditionalAndPatternProperties;
use Hearth\Generated\Admin\Runtime\AdditionalPropertiesInterface;
class AdminUserPermission implements AdditionalPropertiesInterface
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
    protected $permission;
    /**
     * @var string|null
     */
    protected $scopeType;
    /**
     * @var string|null
     */
    protected $orgId;
    /**
     * @var string|null
     */
    protected $grantedBy;
    /**
     * Microseconds since the Unix epoch.
     *
     * @var int|null
     */
    protected $grantedAt;
    /**
     * @return string|null
     */
    public function getPermission(): ?string
    {
        return $this->permission;
    }
    /**
     * @param string|null $permission
     *
     * @return self
     */
    public function setPermission(?string $permission): self
    {
        $this->initialized['permission'] = true;
        $this->permission = $permission;
        return $this;
    }
    /**
     * @return string|null
     */
    public function getScopeType(): ?string
    {
        return $this->scopeType;
    }
    /**
     * @param string|null $scopeType
     *
     * @return self
     */
    public function setScopeType(?string $scopeType): self
    {
        $this->initialized['scopeType'] = true;
        $this->scopeType = $scopeType;
        return $this;
    }
    /**
     * @return string|null
     */
    public function getOrgId(): ?string
    {
        return $this->orgId;
    }
    /**
     * @param string|null $orgId
     *
     * @return self
     */
    public function setOrgId(?string $orgId): self
    {
        $this->initialized['orgId'] = true;
        $this->orgId = $orgId;
        return $this;
    }
    /**
     * @return string|null
     */
    public function getGrantedBy(): ?string
    {
        return $this->grantedBy;
    }
    /**
     * @param string|null $grantedBy
     *
     * @return self
     */
    public function setGrantedBy(?string $grantedBy): self
    {
        $this->initialized['grantedBy'] = true;
        $this->grantedBy = $grantedBy;
        return $this;
    }
    /**
     * Microseconds since the Unix epoch.
     *
     * @return int|null
     */
    public function getGrantedAt(): ?int
    {
        return $this->grantedAt;
    }
    /**
     * Microseconds since the Unix epoch.
     *
     * @param int|null $grantedAt
     *
     * @return self
     */
    public function setGrantedAt(?int $grantedAt): self
    {
        $this->initialized['grantedAt'] = true;
        $this->grantedAt = $grantedAt;
        return $this;
    }
    public function definedProperties(): array
    {
        return ['permission' => ['permission', 'getPermission', 'setPermission'], 'scopeType' => ['scope_type', 'getScopeType', 'setScopeType'], 'orgId' => ['org_id', 'getOrgId', 'setOrgId'], 'grantedBy' => ['granted_by', 'getGrantedBy', 'setGrantedBy'], 'grantedAt' => ['granted_at', 'getGrantedAt', 'setGrantedAt']];
    }
}