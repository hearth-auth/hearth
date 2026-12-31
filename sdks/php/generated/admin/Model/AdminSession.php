<?php

namespace Hearth\Generated\Admin\Model;

use Hearth\Generated\Admin\Runtime\AdditionalAndPatternProperties;
use Hearth\Generated\Admin\Runtime\AdditionalPropertiesInterface;
class AdminSession implements AdditionalPropertiesInterface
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
    protected $id;
    /**
     * @var string|null
     */
    protected $userId;
    /**
     * Microseconds since the Unix epoch.
     *
     * @var int|null
     */
    protected $createdAt;
    /**
     * Microseconds since the Unix epoch.
     *
     * @var int|null
     */
    protected $expiresAt;
    /**
     * Microseconds since the Unix epoch.
     *
     * @var int|null
     */
    protected $lastRefreshedAt;
    /**
     * @var string|null
     */
    protected $ipAddress;
    /**
     * @var string|null
     */
    protected $deviceLabel;
    /**
     * @return string|null
     */
    public function getId(): ?string
    {
        return $this->id;
    }
    /**
     * @param string|null $id
     *
     * @return self
     */
    public function setId(?string $id): self
    {
        $this->initialized['id'] = true;
        $this->id = $id;
        return $this;
    }
    /**
     * @return string|null
     */
    public function getUserId(): ?string
    {
        return $this->userId;
    }
    /**
     * @param string|null $userId
     *
     * @return self
     */
    public function setUserId(?string $userId): self
    {
        $this->initialized['userId'] = true;
        $this->userId = $userId;
        return $this;
    }
    /**
     * Microseconds since the Unix epoch.
     *
     * @return int|null
     */
    public function getCreatedAt(): ?int
    {
        return $this->createdAt;
    }
    /**
     * Microseconds since the Unix epoch.
     *
     * @param int|null $createdAt
     *
     * @return self
     */
    public function setCreatedAt(?int $createdAt): self
    {
        $this->initialized['createdAt'] = true;
        $this->createdAt = $createdAt;
        return $this;
    }
    /**
     * Microseconds since the Unix epoch.
     *
     * @return int|null
     */
    public function getExpiresAt(): ?int
    {
        return $this->expiresAt;
    }
    /**
     * Microseconds since the Unix epoch.
     *
     * @param int|null $expiresAt
     *
     * @return self
     */
    public function setExpiresAt(?int $expiresAt): self
    {
        $this->initialized['expiresAt'] = true;
        $this->expiresAt = $expiresAt;
        return $this;
    }
    /**
     * Microseconds since the Unix epoch.
     *
     * @return int|null
     */
    public function getLastRefreshedAt(): ?int
    {
        return $this->lastRefreshedAt;
    }
    /**
     * Microseconds since the Unix epoch.
     *
     * @param int|null $lastRefreshedAt
     *
     * @return self
     */
    public function setLastRefreshedAt(?int $lastRefreshedAt): self
    {
        $this->initialized['lastRefreshedAt'] = true;
        $this->lastRefreshedAt = $lastRefreshedAt;
        return $this;
    }
    /**
     * @return string|null
     */
    public function getIpAddress(): ?string
    {
        return $this->ipAddress;
    }
    /**
     * @param string|null $ipAddress
     *
     * @return self
     */
    public function setIpAddress(?string $ipAddress): self
    {
        $this->initialized['ipAddress'] = true;
        $this->ipAddress = $ipAddress;
        return $this;
    }
    /**
     * @return string|null
     */
    public function getDeviceLabel(): ?string
    {
        return $this->deviceLabel;
    }
    /**
     * @param string|null $deviceLabel
     *
     * @return self
     */
    public function setDeviceLabel(?string $deviceLabel): self
    {
        $this->initialized['deviceLabel'] = true;
        $this->deviceLabel = $deviceLabel;
        return $this;
    }
    public function definedProperties(): array
    {
        return ['id' => ['id', 'getId', 'setId'], 'userId' => ['user_id', 'getUserId', 'setUserId'], 'createdAt' => ['created_at', 'getCreatedAt', 'setCreatedAt'], 'expiresAt' => ['expires_at', 'getExpiresAt', 'setExpiresAt'], 'lastRefreshedAt' => ['last_refreshed_at', 'getLastRefreshedAt', 'setLastRefreshedAt'], 'ipAddress' => ['ip_address', 'getIpAddress', 'setIpAddress'], 'deviceLabel' => ['device_label', 'getDeviceLabel', 'setDeviceLabel']];
    }
}