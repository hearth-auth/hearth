<?php

namespace Hearth\Generated\Admin\Model;

use Hearth\Generated\Admin\Runtime\AdditionalAndPatternProperties;
use Hearth\Generated\Admin\Runtime\AdditionalPropertiesInterface;
class AdminRealmsIdMoveUsersPostResponse200 implements AdditionalPropertiesInterface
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
     * @var int|null
     */
    protected $done;
    /**
     * Users who stay in the source realm, each with the reason
     *
     * @var list<string>|null
     */
    protected $left;
    /**
     * @var list<string>|null
     */
    protected $notCopied;
    /**
     * @var list<string>|null
     */
    protected $organizations;
    /**
     * @var string|null
     */
    protected $next;
    /**
     * @return int|null
     */
    public function getDone(): ?int
    {
        return $this->done;
    }
    /**
     * @param int|null $done
     *
     * @return self
     */
    public function setDone(?int $done): self
    {
        $this->initialized['done'] = true;
        $this->done = $done;
        return $this;
    }
    /**
     * Users who stay in the source realm, each with the reason
     *
     * @return list<string>|null
     */
    public function getLeft(): ?array
    {
        return $this->left;
    }
    /**
     * Users who stay in the source realm, each with the reason
     *
     * @param list<string>|null $left
     *
     * @return self
     */
    public function setLeft(?array $left): self
    {
        $this->initialized['left'] = true;
        $this->left = $left;
        return $this;
    }
    /**
     * @return list<string>|null
     */
    public function getNotCopied(): ?array
    {
        return $this->notCopied;
    }
    /**
     * @param list<string>|null $notCopied
     *
     * @return self
     */
    public function setNotCopied(?array $notCopied): self
    {
        $this->initialized['notCopied'] = true;
        $this->notCopied = $notCopied;
        return $this;
    }
    /**
     * @return list<string>|null
     */
    public function getOrganizations(): ?array
    {
        return $this->organizations;
    }
    /**
     * @param list<string>|null $organizations
     *
     * @return self
     */
    public function setOrganizations(?array $organizations): self
    {
        $this->initialized['organizations'] = true;
        $this->organizations = $organizations;
        return $this;
    }
    /**
     * @return string|null
     */
    public function getNext(): ?string
    {
        return $this->next;
    }
    /**
     * @param string|null $next
     *
     * @return self
     */
    public function setNext(?string $next): self
    {
        $this->initialized['next'] = true;
        $this->next = $next;
        return $this;
    }
    public function definedProperties(): array
    {
        return ['done' => ['done', 'getDone', 'setDone'], 'left' => ['left', 'getLeft', 'setLeft'], 'notCopied' => ['not_copied', 'getNotCopied', 'setNotCopied'], 'organizations' => ['organizations', 'getOrganizations', 'setOrganizations'], 'next' => ['next', 'getNext', 'setNext']];
    }
}