<?php

namespace Hearth\Generated\Admin\Model;

use Hearth\Generated\Admin\Runtime\AdditionalAndPatternProperties;
use Hearth\Generated\Admin\Runtime\AdditionalPropertiesInterface;
class AdminOrganizationMember implements AdditionalPropertiesInterface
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
    protected $userId;
    /**
     * @var string|null
     */
    protected $role;
    /**
     * Microseconds since the Unix epoch.
     *
     * @var int|null
     */
    protected $joinedAt;
    /**
     * @return string|null
     */
    public function getUserId(): ?string
    {
        return $this->userId;
    }
    /**
     * @param string|null $userId
     *
     * @return self
     */
    public function setUserId(?string $userId): self
    {
        $this->initialized['userId'] = true;
        $this->userId = $userId;
        return $this;
    }
    /**
     * @return string|null
     */
    public function getRole(): ?string
    {
        return $this->role;
    }
    /**
     * @param string|null $role
     *
     * @return self
     */
    public function setRole(?string $role): self
    {
        $this->initialized['role'] = true;
        $this->role = $role;
        return $this;
    }
    /**
     * Microseconds since the Unix epoch.
     *
     * @return int|null
     */
    public function getJoinedAt(): ?int
    {
        return $this->joinedAt;
    }
    /**
     * Microseconds since the Unix epoch.
     *
     * @param int|null $joinedAt
     *
     * @return self
     */
    public function setJoinedAt(?int $joinedAt): self
    {
        $this->initialized['joinedAt'] = true;
        $this->joinedAt = $joinedAt;
        return $this;
    }
    public function definedProperties(): array
    {
        return ['userId' => ['user_id', 'getUserId', 'setUserId'], 'role' => ['role', 'getRole', 'setRole'], 'joinedAt' => ['joined_at', 'getJoinedAt', 'setJoinedAt']];
    }
}