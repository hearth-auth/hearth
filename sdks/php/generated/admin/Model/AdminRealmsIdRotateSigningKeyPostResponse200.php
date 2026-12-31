<?php

namespace Hearth\Generated\Admin\Model;

use Hearth\Generated\Admin\Runtime\AdditionalAndPatternProperties;
use Hearth\Generated\Admin\Runtime\AdditionalPropertiesInterface;
class AdminRealmsIdRotateSigningKeyPostResponse200 implements AdditionalPropertiesInterface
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
     * @var string|null
     */
    protected $message;
    /**
     * @var int|null
     */
    protected $gracePeriodSecs;
    /**
     * @return string|null
     */
    public function getMessage(): ?string
    {
        return $this->message;
    }
    /**
     * @param string|null $message
     *
     * @return self
     */
    public function setMessage(?string $message): self
    {
        $this->initialized['message'] = true;
        $this->message = $message;
        return $this;
    }
    /**
     * @return int|null
     */
    public function getGracePeriodSecs(): ?int
    {
        return $this->gracePeriodSecs;
    }
    /**
     * @param int|null $gracePeriodSecs
     *
     * @return self
     */
    public function setGracePeriodSecs(?int $gracePeriodSecs): self
    {
        $this->initialized['gracePeriodSecs'] = true;
        $this->gracePeriodSecs = $gracePeriodSecs;
        return $this;
    }
    public function definedProperties(): array
    {
        return ['message' => ['message', 'getMessage', 'setMessage'], 'gracePeriodSecs' => ['grace_period_secs', 'getGracePeriodSecs', 'setGracePeriodSecs']];
    }
}