<?php

namespace Hearth\Generated\Admin\Model;

use Hearth\Generated\Admin\Runtime\AdditionalAndPatternProperties;
use Hearth\Generated\Admin\Runtime\AdditionalPropertiesInterface;
class AdminBulkUserResult implements AdditionalPropertiesInterface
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
     * The place of the entry in the request; left out when it is 0
     *
     * @var int|null
     */
    protected $index;
    /**
     * Left out when the entry failed
     *
     * @var bool|null
     */
    protected $success;
    /**
     * A user record within a realm.
     *
     * @var V1User|null
     */
    protected $user;
    /**
     * @var string|null
     */
    protected $error;
    /**
     * The place of the entry in the request; left out when it is 0
     *
     * @return int|null
     */
    public function getIndex(): ?int
    {
        return $this->index;
    }
    /**
     * The place of the entry in the request; left out when it is 0
     *
     * @param int|null $index
     *
     * @return self
     */
    public function setIndex(?int $index): self
    {
        $this->initialized['index'] = true;
        $this->index = $index;
        return $this;
    }
    /**
     * Left out when the entry failed
     *
     * @return bool|null
     */
    public function getSuccess(): ?bool
    {
        return $this->success;
    }
    /**
     * Left out when the entry failed
     *
     * @param bool|null $success
     *
     * @return self
     */
    public function setSuccess(?bool $success): self
    {
        $this->initialized['success'] = true;
        $this->success = $success;
        return $this;
    }
    /**
     * A user record within a realm.
     *
     * @return V1User|null
     */
    public function getUser(): ?V1User
    {
        return $this->user;
    }
    /**
     * A user record within a realm.
     *
     * @param V1User|null $user
     *
     * @return self
     */
    public function setUser(?V1User $user): self
    {
        $this->initialized['user'] = true;
        $this->user = $user;
        return $this;
    }
    /**
     * @return string|null
     */
    public function getError(): ?string
    {
        return $this->error;
    }
    /**
     * @param string|null $error
     *
     * @return self
     */
    public function setError(?string $error): self
    {
        $this->initialized['error'] = true;
        $this->error = $error;
        return $this;
    }
    public function definedProperties(): array
    {
        return ['index' => ['index', 'getIndex', 'setIndex'], 'success' => ['success', 'getSuccess', 'setSuccess'], 'user' => ['user', 'getUser', 'setUser'], 'error' => ['error', 'getError', 'setError']];
    }
}