<?php

namespace Hearth\Generated\Admin\Model;

class AdminClusterReplaceMemberRequest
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
     * The caught-up learner that takes the voter's place.
     *
     * @var int|null
     */
    protected $newNodeId;
    /**
     * The caught-up learner that takes the voter's place.
     *
     * @return int|null
     */
    public function getNewNodeId(): ?int
    {
        return $this->newNodeId;
    }
    /**
     * The caught-up learner that takes the voter's place.
     *
     * @param int|null $newNodeId
     *
     * @return self
     */
    public function setNewNodeId(?int $newNodeId): self
    {
        $this->initialized['newNodeId'] = true;
        $this->newNodeId = $newNodeId;
        return $this;
    }
}