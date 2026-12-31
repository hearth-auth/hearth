<?php

namespace Hearth\Generated\Admin\Model;

use Hearth\Generated\Admin\Runtime\AdditionalAndPatternProperties;
use Hearth\Generated\Admin\Runtime\AdditionalPropertiesInterface;
class AdminAuditVerifyPostResponse200 implements AdditionalPropertiesInterface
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
     * @var bool|null
     */
    protected $ok;
    /**
     * @var int|null
     */
    protected $eventCount;
    /**
     * @return bool|null
     */
    public function getOk(): ?bool
    {
        return $this->ok;
    }
    /**
     * @param bool|null $ok
     *
     * @return self
     */
    public function setOk(?bool $ok): self
    {
        $this->initialized['ok'] = true;
        $this->ok = $ok;
        return $this;
    }
    /**
     * @return int|null
     */
    public function getEventCount(): ?int
    {
        return $this->eventCount;
    }
    /**
     * @param int|null $eventCount
     *
     * @return self
     */
    public function setEventCount(?int $eventCount): self
    {
        $this->initialized['eventCount'] = true;
        $this->eventCount = $eventCount;
        return $this;
    }
    public function definedProperties(): array
    {
        return ['ok' => ['ok', 'getOk', 'setOk'], 'eventCount' => ['event_count', 'getEventCount', 'setEventCount']];
    }
}