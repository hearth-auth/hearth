<?php

namespace Hearth\Generated\Admin\Model;

class AdminClusterMember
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
     * @var int|null
     */
    protected $nodeId;
    /**
     * The peer address the members dial, `host:port`.
     *
     * @var string|null
     */
    protected $address;
    /**
     * @var string|null
     */
    protected $role;
    /**
     * The last log index the leader knows the member holds; null until it has matched one.
     *
     * @var int|null
     */
    protected $matchedIndex;
    /**
     * How many entries the member trails the leader's last log index; null when `matched_index` is.
     *
     * @var int|null
     */
    protected $lag;
    /**
     * Milliseconds since the member last acknowledged the leader in its current term; 0 for the leader; null for a member that has not answered in this term.
     *
     * @var int|null
     */
    protected $lastContactMs;
    /**
     * @return int|null
     */
    public function getNodeId(): ?int
    {
        return $this->nodeId;
    }
    /**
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
     * The peer address the members dial, `host:port`.
     *
     * @return string|null
     */
    public function getAddress(): ?string
    {
        return $this->address;
    }
    /**
     * The peer address the members dial, `host:port`.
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
     * The last log index the leader knows the member holds; null until it has matched one.
     *
     * @return int|null
     */
    public function getMatchedIndex(): ?int
    {
        return $this->matchedIndex;
    }
    /**
     * The last log index the leader knows the member holds; null until it has matched one.
     *
     * @param int|null $matchedIndex
     *
     * @return self
     */
    public function setMatchedIndex(?int $matchedIndex): self
    {
        $this->initialized['matchedIndex'] = true;
        $this->matchedIndex = $matchedIndex;
        return $this;
    }
    /**
     * How many entries the member trails the leader's last log index; null when `matched_index` is.
     *
     * @return int|null
     */
    public function getLag(): ?int
    {
        return $this->lag;
    }
    /**
     * How many entries the member trails the leader's last log index; null when `matched_index` is.
     *
     * @param int|null $lag
     *
     * @return self
     */
    public function setLag(?int $lag): self
    {
        $this->initialized['lag'] = true;
        $this->lag = $lag;
        return $this;
    }
    /**
     * Milliseconds since the member last acknowledged the leader in its current term; 0 for the leader; null for a member that has not answered in this term.
     *
     * @return int|null
     */
    public function getLastContactMs(): ?int
    {
        return $this->lastContactMs;
    }
    /**
     * Milliseconds since the member last acknowledged the leader in its current term; 0 for the leader; null for a member that has not answered in this term.
     *
     * @param int|null $lastContactMs
     *
     * @return self
     */
    public function setLastContactMs(?int $lastContactMs): self
    {
        $this->initialized['lastContactMs'] = true;
        $this->lastContactMs = $lastContactMs;
        return $this;
    }
}