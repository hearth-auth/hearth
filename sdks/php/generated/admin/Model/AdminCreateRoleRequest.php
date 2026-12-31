<?php

namespace Hearth\Generated\Admin\Model;

use Hearth\Generated\Admin\Runtime\AdditionalAndPatternProperties;
use Hearth\Generated\Admin\Runtime\AdditionalPropertiesInterface;
class AdminCreateRoleRequest implements AdditionalPropertiesInterface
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
    protected $name;
    /**
     * @var string|null
     */
    protected $description;
    /**
     * @var list<string>|null
     */
    protected $permissions;
    /**
     * @var list<string>|null
     */
    protected $parentRoles;
    /**
     * Where the role can be assigned: in the whole realm, in an organization, or both. Default `realm`.
     *
     * @var string|null
     */
    protected $scopeKind;
    /**
     * @return string|null
     */
    public function getName(): ?string
    {
        return $this->name;
    }
    /**
     * @param string|null $name
     *
     * @return self
     */
    public function setName(?string $name): self
    {
        $this->initialized['name'] = true;
        $this->name = $name;
        return $this;
    }
    /**
     * @return string|null
     */
    public function getDescription(): ?string
    {
        return $this->description;
    }
    /**
     * @param string|null $description
     *
     * @return self
     */
    public function setDescription(?string $description): self
    {
        $this->initialized['description'] = true;
        $this->description = $description;
        return $this;
    }
    /**
     * @return list<string>|null
     */
    public function getPermissions(): ?array
    {
        return $this->permissions;
    }
    /**
     * @param list<string>|null $permissions
     *
     * @return self
     */
    public function setPermissions(?array $permissions): self
    {
        $this->initialized['permissions'] = true;
        $this->permissions = $permissions;
        return $this;
    }
    /**
     * @return list<string>|null
     */
    public function getParentRoles(): ?array
    {
        return $this->parentRoles;
    }
    /**
     * @param list<string>|null $parentRoles
     *
     * @return self
     */
    public function setParentRoles(?array $parentRoles): self
    {
        $this->initialized['parentRoles'] = true;
        $this->parentRoles = $parentRoles;
        return $this;
    }
    /**
     * Where the role can be assigned: in the whole realm, in an organization, or both. Default `realm`.
     *
     * @return string|null
     */
    public function getScopeKind(): ?string
    {
        return $this->scopeKind;
    }
    /**
     * Where the role can be assigned: in the whole realm, in an organization, or both. Default `realm`.
     *
     * @param string|null $scopeKind
     *
     * @return self
     */
    public function setScopeKind(?string $scopeKind): self
    {
        $this->initialized['scopeKind'] = true;
        $this->scopeKind = $scopeKind;
        return $this;
    }
    public function definedProperties(): array
    {
        return ['name' => ['name', 'getName', 'setName'], 'description' => ['description', 'getDescription', 'setDescription'], 'permissions' => ['permissions', 'getPermissions', 'setPermissions'], 'parentRoles' => ['parent_roles', 'getParentRoles', 'setParentRoles'], 'scopeKind' => ['scope_kind', 'getScopeKind', 'setScopeKind']];
    }
}