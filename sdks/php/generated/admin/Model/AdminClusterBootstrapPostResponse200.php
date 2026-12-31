<?php

namespace Hearth\Generated\Admin\Model;

use Hearth\Generated\Admin\Runtime\AdditionalAndPatternProperties;
use Hearth\Generated\Admin\Runtime\AdditionalPropertiesInterface;
class AdminClusterBootstrapPostResponse200 implements AdditionalPropertiesInterface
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
    protected $nodeId;
    /**
     * @var int|null
     */
    protected $term;
    /**
     * @var int|null
     */
    protected $leaderId;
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
     * @return int|null
     */
    public function getTerm(): ?int
    {
        return $this->term;
    }
    /**
     * @param int|null $term
     *
     * @return self
     */
    public function setTerm(?int $term): self
    {
        $this->initialized['term'] = true;
        $this->term = $term;
        return $this;
    }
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
    public function definedProperties(): array
    {
        return ['nodeId' => ['node_id', 'getNodeId', 'setNodeId'], 'term' => ['term', 'getTerm', 'setTerm'], 'leaderId' => ['leader_id', 'getLeaderId', 'setLeaderId']];
    }
}