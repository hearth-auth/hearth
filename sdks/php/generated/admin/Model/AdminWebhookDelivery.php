<?php

namespace Hearth\Generated\Admin\Model;

use Hearth\Generated\Admin\Runtime\AdditionalAndPatternProperties;
use Hearth\Generated\Admin\Runtime\AdditionalPropertiesInterface;
class AdminWebhookDelivery implements AdditionalPropertiesInterface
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
    protected $webhookId;
    /**
     * @var string|null
     */
    protected $realmId;
    /**
     * @var string|null
     */
    protected $eventId;
    /**
     * @var int|null
     */
    protected $attempt;
    /**
     * @var string|null
     */
    protected $status;
    /**
     * The HTTP status of the receiver
     *
     * @var int|null
     */
    protected $responseStatus;
    /**
     * @var string|null
     */
    protected $errorMessage;
    /**
     * Microseconds since the Unix epoch.
     *
     * @var int|null
     */
    protected $attemptedAt;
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
    public function getWebhookId(): ?string
    {
        return $this->webhookId;
    }
    /**
     * @param string|null $webhookId
     *
     * @return self
     */
    public function setWebhookId(?string $webhookId): self
    {
        $this->initialized['webhookId'] = true;
        $this->webhookId = $webhookId;
        return $this;
    }
    /**
     * @return string|null
     */
    public function getRealmId(): ?string
    {
        return $this->realmId;
    }
    /**
     * @param string|null $realmId
     *
     * @return self
     */
    public function setRealmId(?string $realmId): self
    {
        $this->initialized['realmId'] = true;
        $this->realmId = $realmId;
        return $this;
    }
    /**
     * @return string|null
     */
    public function getEventId(): ?string
    {
        return $this->eventId;
    }
    /**
     * @param string|null $eventId
     *
     * @return self
     */
    public function setEventId(?string $eventId): self
    {
        $this->initialized['eventId'] = true;
        $this->eventId = $eventId;
        return $this;
    }
    /**
     * @return int|null
     */
    public function getAttempt(): ?int
    {
        return $this->attempt;
    }
    /**
     * @param int|null $attempt
     *
     * @return self
     */
    public function setAttempt(?int $attempt): self
    {
        $this->initialized['attempt'] = true;
        $this->attempt = $attempt;
        return $this;
    }
    /**
     * @return string|null
     */
    public function getStatus(): ?string
    {
        return $this->status;
    }
    /**
     * @param string|null $status
     *
     * @return self
     */
    public function setStatus(?string $status): self
    {
        $this->initialized['status'] = true;
        $this->status = $status;
        return $this;
    }
    /**
     * The HTTP status of the receiver
     *
     * @return int|null
     */
    public function getResponseStatus(): ?int
    {
        return $this->responseStatus;
    }
    /**
     * The HTTP status of the receiver
     *
     * @param int|null $responseStatus
     *
     * @return self
     */
    public function setResponseStatus(?int $responseStatus): self
    {
        $this->initialized['responseStatus'] = true;
        $this->responseStatus = $responseStatus;
        return $this;
    }
    /**
     * @return string|null
     */
    public function getErrorMessage(): ?string
    {
        return $this->errorMessage;
    }
    /**
     * @param string|null $errorMessage
     *
     * @return self
     */
    public function setErrorMessage(?string $errorMessage): self
    {
        $this->initialized['errorMessage'] = true;
        $this->errorMessage = $errorMessage;
        return $this;
    }
    /**
     * Microseconds since the Unix epoch.
     *
     * @return int|null
     */
    public function getAttemptedAt(): ?int
    {
        return $this->attemptedAt;
    }
    /**
     * Microseconds since the Unix epoch.
     *
     * @param int|null $attemptedAt
     *
     * @return self
     */
    public function setAttemptedAt(?int $attemptedAt): self
    {
        $this->initialized['attemptedAt'] = true;
        $this->attemptedAt = $attemptedAt;
        return $this;
    }
    public function definedProperties(): array
    {
        return ['id' => ['id', 'getId', 'setId'], 'webhookId' => ['webhook_id', 'getWebhookId', 'setWebhookId'], 'realmId' => ['realm_id', 'getRealmId', 'setRealmId'], 'eventId' => ['event_id', 'getEventId', 'setEventId'], 'attempt' => ['attempt', 'getAttempt', 'setAttempt'], 'status' => ['status', 'getStatus', 'setStatus'], 'responseStatus' => ['response_status', 'getResponseStatus', 'setResponseStatus'], 'errorMessage' => ['error_message', 'getErrorMessage', 'setErrorMessage'], 'attemptedAt' => ['attempted_at', 'getAttemptedAt', 'setAttemptedAt']];
    }
}