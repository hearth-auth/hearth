<?php

namespace Hearth\Generated\Admin\Model;

use Hearth\Generated\Admin\Runtime\AdditionalAndPatternProperties;
use Hearth\Generated\Admin\Runtime\AdditionalPropertiesInterface;
class AdminClusterStatusPeersItem implements AdditionalPropertiesInterface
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
    protected $id;
    /**
     * @var string|null
     */
    protected $addr;
    /**
     * True only in the answer of the leader
     *
     * @var bool|null
     */
    protected $isHealthy;
    /**
     * @return int|null
     */
    public function getId(): ?int
    {
        return $this->id;
    }
    /**
     * @param int|null $id
     *
     * @return self
     */
    public function setId(?int $id): self
    {
        $this->initialized['id'] = true;
        $this->id = $id;
        return $this;
    }
    /**
     * @return string|null
     */
    public function getAddr(): ?string
    {
        return $this->addr;
    }
    /**
     * @param string|null $addr
     *
     * @return self
     */
    public function setAddr(?string $addr): self
    {
        $this->initialized['addr'] = true;
        $this->addr = $addr;
        return $this;
    }
    /**
     * True only in the answer of the leader
     *
     * @return bool|null
     */
    public function getIsHealthy(): ?bool
    {
        return $this->isHealthy;
    }
    /**
     * True only in the answer of the leader
     *
     * @param bool|null $isHealthy
     *
     * @return self
     */
    public function setIsHealthy(?bool $isHealthy): self
    {
        $this->initialized['isHealthy'] = true;
        $this->isHealthy = $isHealthy;
        return $this;
    }
    public function definedProperties(): array
    {
        return ['id' => ['id', 'getId', 'setId'], 'addr' => ['addr', 'getAddr', 'setAddr'], 'isHealthy' => ['is_healthy', 'getIsHealthy', 'setIsHealthy']];
    }
}