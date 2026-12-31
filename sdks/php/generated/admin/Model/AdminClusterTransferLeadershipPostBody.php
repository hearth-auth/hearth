<?php

namespace Hearth\Generated\Admin\Model;

class AdminClusterTransferLeadershipPostBody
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
     * Refused with 422
     *
     * @var int|null
     */
    protected $targetNodeId;
    /**
     * Refused with 422
     *
     * @return int|null
     */
    public function getTargetNodeId(): ?int
    {
        return $this->targetNodeId;
    }
    /**
     * Refused with 422
     *
     * @param int|null $targetNodeId
     *
     * @return self
     */
    public function setTargetNodeId(?int $targetNodeId): self
    {
        $this->initialized['targetNodeId'] = true;
        $this->targetNodeId = $targetNodeId;
        return $this;
    }
}