<?php

namespace Hearth\Generated\Admin\Model;

class AdminClusterAddMemberRequest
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
     * The new node's `cluster.node_id`. A retired ID is refused.
     *
     * @var int|null
     */
    protected $nodeId;
    /**
     * The new node's peer address as the members dial it: `host:port`, the port from 1 to 65535, an IPv6 address in brackets.
     *
     * @var string|null
     */
    protected $address;
    /**
     * The new node's `cluster.node_id`. A retired ID is refused.
     *
     * @return int|null
     */
    public function getNodeId(): ?int
    {
        return $this->nodeId;
    }
    /**
     * The new node's `cluster.node_id`. A retired ID is refused.
     *
     * @param int|null $nodeId
     *
     * @return self
     */
    public function setNodeId(?int $nodeId): self
    {
        $this->initialized['nodeId'] = true;
        $this->nodeId = $nodeId;
        return $this;
    }
    /**
     * The new node's peer address as the members dial it: `host:port`, the port from 1 to 65535, an IPv6 address in brackets.
     *
     * @return string|null
     */
    public function getAddress(): ?string
    {
        return $this->address;
    }
    /**
     * The new node's peer address as the members dial it: `host:port`, the port from 1 to 65535, an IPv6 address in brackets.
     *
     * @param string|null $address
     *
     * @return self
     */
    public function setAddress(?string $address): self
    {
        $this->initialized['address'] = true;
        $this->address = $address;
        return $this;
    }
}