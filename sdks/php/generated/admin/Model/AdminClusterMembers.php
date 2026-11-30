<?php

namespace Hearth\Generated\Admin\Model;

class AdminClusterMembers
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
    protected $leaderId;
    /**
     * By ascending node ID; while `joint`, the voters of both sets.
     *
     * @var list<AdminClusterMember>|null
     */
    protected $voters;
    /**
     * By ascending node ID.
     *
     * @var list<AdminClusterMember>|null
     */
    protected $learners;
    /**
     * A voter change is in its joint phase.
     *
     * @var bool|null
     */
    protected $joint;
    /**
     * One voter set, or two while `joint` (the old set first); each by ascending node ID.
     *
     * @var list<list<int>>|null
     */
    protected $voterSets;
    /**
     * Every retired node ID, ascending. A retired ID is never reused.
     *
     * @var list<int>|null
     */
    protected $retired;
    /**
     * The answering node's `cluster.peers` differs from the membership. `peers` seeds the first membership only; edit it to match.
     *
     * @var bool|null
     */
    protected $peersDrift;
    /**
     * @return int|null
     */
    public function getLeaderId(): ?int
    {
        return $this->leaderId;
    }
    /**
     * @param int|null $leaderId
     *
     * @return self
     */
    public function setLeaderId(?int $leaderId): self
    {
        $this->initialized['leaderId'] = true;
        $this->leaderId = $leaderId;
        return $this;
    }
    /**
     * By ascending node ID; while `joint`, the voters of both sets.
     *
     * @return list<AdminClusterMember>|null
     */
    public function getVoters(): ?array
    {
        return $this->voters;
    }
    /**
     * By ascending node ID; while `joint`, the voters of both sets.
     *
     * @param list<AdminClusterMember>|null $voters
     *
     * @return self
     */
    public function setVoters(?array $voters): self
    {
        $this->initialized['voters'] = true;
        $this->voters = $voters;
        return $this;
    }
    /**
     * By ascending node ID.
     *
     * @return list<AdminClusterMember>|null
     */
    public function getLearners(): ?array
    {
        return $this->learners;
    }
    /**
     * By ascending node ID.
     *
     * @param list<AdminClusterMember>|null $learners
     *
     * @return self
     */
    public function setLearners(?array $learners): self
    {
        $this->initialized['learners'] = true;
        $this->learners = $learners;
        return $this;
    }
    /**
     * A voter change is in its joint phase.
     *
     * @return bool|null
     */
    public function getJoint(): ?bool
    {
        return $this->joint;
    }
    /**
     * A voter change is in its joint phase.
     *
     * @param bool|null $joint
     *
     * @return self
     */
    public function setJoint(?bool $joint): self
    {
        $this->initialized['joint'] = true;
        $this->joint = $joint;
        return $this;
    }
    /**
     * One voter set, or two while `joint` (the old set first); each by ascending node ID.
     *
     * @return list<list<int>>|null
     */
    public function getVoterSets(): ?array
    {
        return $this->voterSets;
    }
    /**
     * One voter set, or two while `joint` (the old set first); each by ascending node ID.
     *
     * @param list<list<int>>|null $voterSets
     *
     * @return self
     */
    public function setVoterSets(?array $voterSets): self
    {
        $this->initialized['voterSets'] = true;
        $this->voterSets = $voterSets;
        return $this;
    }
    /**
     * Every retired node ID, ascending. A retired ID is never reused.
     *
     * @return list<int>|null
     */
    public function getRetired(): ?array
    {
        return $this->retired;
    }
    /**
     * Every retired node ID, ascending. A retired ID is never reused.
     *
     * @param list<int>|null $retired
     *
     * @return self
     */
    public function setRetired(?array $retired): self
    {
        $this->initialized['retired'] = true;
        $this->retired = $retired;
        return $this;
    }
    /**
     * The answering node's `cluster.peers` differs from the membership. `peers` seeds the first membership only; edit it to match.
     *
     * @return bool|null
     */
    public function getPeersDrift(): ?bool
    {
        return $this->peersDrift;
    }
    /**
     * The answering node's `cluster.peers` differs from the membership. `peers` seeds the first membership only; edit it to match.
     *
     * @param bool|null $peersDrift
     *
     * @return self
     */
    public function setPeersDrift(?bool $peersDrift): self
    {
        $this->initialized['peersDrift'] = true;
        $this->peersDrift = $peersDrift;
        return $this;
    }
}