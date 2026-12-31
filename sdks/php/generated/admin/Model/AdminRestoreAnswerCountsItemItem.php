<?php

namespace Hearth\Generated\Admin\Model;

use Hearth\Generated\Admin\Runtime\AdditionalAndPatternProperties;
use Hearth\Generated\Admin\Runtime\AdditionalPropertiesInterface;
class AdminRestoreAnswerCountsItemItem implements AdditionalPropertiesInterface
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
    protected $created;
    /**
     * @var int|null
     */
    protected $skipped;
    /**
     * @var int|null
     */
    protected $overwritten;
    /**
     * @var int|null
     */
    protected $errored;
    /**
     * @return int|null
     */
    public function getCreated(): ?int
    {
        return $this->created;
    }
    /**
     * @param int|null $created
     *
     * @return self
     */
    public function setCreated(?int $created): self
    {
        $this->initialized['created'] = true;
        $this->created = $created;
        return $this;
    }
    /**
     * @return int|null
     */
    public function getSkipped(): ?int
    {
        return $this->skipped;
    }
    /**
     * @param int|null $skipped
     *
     * @return self
     */
    public function setSkipped(?int $skipped): self
    {
        $this->initialized['skipped'] = true;
        $this->skipped = $skipped;
        return $this;
    }
    /**
     * @return int|null
     */
    public function getOverwritten(): ?int
    {
        return $this->overwritten;
    }
    /**
     * @param int|null $overwritten
     *
     * @return self
     */
    public function setOverwritten(?int $overwritten): self
    {
        $this->initialized['overwritten'] = true;
        $this->overwritten = $overwritten;
        return $this;
    }
    /**
     * @return int|null
     */
    public function getErrored(): ?int
    {
        return $this->errored;
    }
    /**
     * @param int|null $errored
     *
     * @return self
     */
    public function setErrored(?int $errored): self
    {
        $this->initialized['errored'] = true;
        $this->errored = $errored;
        return $this;
    }
    public function definedProperties(): array
    {
        return ['created' => ['created', 'getCreated', 'setCreated'], 'skipped' => ['skipped', 'getSkipped', 'setSkipped'], 'overwritten' => ['overwritten', 'getOverwritten', 'setOverwritten'], 'errored' => ['errored', 'getErrored', 'setErrored']];
    }
}