<?php

namespace Hearth\Generated\Admin\Model;

use Hearth\Generated\Admin\Runtime\AdditionalAndPatternProperties;
use Hearth\Generated\Admin\Runtime\AdditionalPropertiesInterface;
class AdminClusterTransferLeadershipPostResponse200 implements AdditionalPropertiesInterface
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
    protected $newLeaderId;
    /**
     * @deprecated
     *
     * @var bool|null
     */
    protected $exactTarget;
    /**
     * @return int|null
     */
    public function getNewLeaderId(): ?int
    {
        return $this->newLeaderId;
    }
    /**
     * @param int|null $newLeaderId
     *
     * @return self
     */
    public function setNewLeaderId(?int $newLeaderId): self
    {
        $this->initialized['newLeaderId'] = true;
        $this->newLeaderId = $newLeaderId;
        return $this;
    }
    /**
     * @deprecated
     *
     * @return bool|null
     */
    public function getExactTarget(): ?bool
    {
        return $this->exactTarget;
    }
    /**
     * @param bool|null $exactTarget
     *
     * @deprecated
     *
     * @return self
     */
    public function setExactTarget(?bool $exactTarget): self
    {
        $this->initialized['exactTarget'] = true;
        $this->exactTarget = $exactTarget;
        return $this;
    }
    public function definedProperties(): array
    {
        return ['newLeaderId' => ['new_leader_id', 'getNewLeaderId', 'setNewLeaderId'], 'exactTarget' => ['exact_target', 'getExactTarget', 'setExactTarget']];
    }
}