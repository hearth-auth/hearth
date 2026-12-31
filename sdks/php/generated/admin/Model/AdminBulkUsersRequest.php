<?php

namespace Hearth\Generated\Admin\Model;

class AdminBulkUsersRequest
{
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
    protected $operation;
    /**
     * @var list<V1CreateUserRequest>|null
     */
    protected $users;
    /**
     * @var list<string>|null
     */
    protected $userIds;
    /**
     * @return string|null
     */
    public function getOperation(): ?string
    {
        return $this->operation;
    }
    /**
     * @param string|null $operation
     *
     * @return self
     */
    public function setOperation(?string $operation): self
    {
        $this->initialized['operation'] = true;
        $this->operation = $operation;
        return $this;
    }
    /**
     * @return list<V1CreateUserRequest>|null
     */
    public function getUsers(): ?array
    {
        return $this->users;
    }
    /**
     * @param list<V1CreateUserRequest>|null $users
     *
     * @return self
     */
    public function setUsers(?array $users): self
    {
        $this->initialized['users'] = true;
        $this->users = $users;
        return $this;
    }
    /**
     * @return list<string>|null
     */
    public function getUserIds(): ?array
    {
        return $this->userIds;
    }
    /**
     * @param list<string>|null $userIds
     *
     * @return self
     */
    public function setUserIds(?array $userIds): self
    {
        $this->initialized['userIds'] = true;
        $this->userIds = $userIds;
        return $this;
    }
}