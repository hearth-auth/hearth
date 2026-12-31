<?php

namespace Hearth\Generated\Admin\Model;

use Hearth\Generated\Admin\Runtime\AdditionalAndPatternProperties;
use Hearth\Generated\Admin\Runtime\AdditionalPropertiesInterface;
class RpcStatus implements AdditionalPropertiesInterface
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
     * An OAuth error code, or a sentence, by route
     *
     * @var string|null
     */
    protected $error;
    /**
     * @var string|null
     */
    protected $errorDescription;
    /**
     * A stable code for a program (docs/guides/error-codes.md)
     *
     * @var string|null
     */
    protected $errorCode;
    /**
     * @var string|null
     */
    protected $message;
    /**
     * With 429, the limit that was reached
     *
     * @var string|null
     */
    protected $limiter;
    /**
     * With `required_action`, what the user must do first
     *
     * @var list<string>|null
     */
    protected $actions;
    /**
     * An OAuth error code, or a sentence, by route
     *
     * @return string|null
     */
    public function getError(): ?string
    {
        return $this->error;
    }
    /**
     * An OAuth error code, or a sentence, by route
     *
     * @param string|null $error
     *
     * @return self
     */
    public function setError(?string $error): self
    {
        $this->initialized['error'] = true;
        $this->error = $error;
        return $this;
    }
    /**
     * @return string|null
     */
    public function getErrorDescription(): ?string
    {
        return $this->errorDescription;
    }
    /**
     * @param string|null $errorDescription
     *
     * @return self
     */
    public function setErrorDescription(?string $errorDescription): self
    {
        $this->initialized['errorDescription'] = true;
        $this->errorDescription = $errorDescription;
        return $this;
    }
    /**
     * A stable code for a program (docs/guides/error-codes.md)
     *
     * @return string|null
     */
    public function getErrorCode(): ?string
    {
        return $this->errorCode;
    }
    /**
     * A stable code for a program (docs/guides/error-codes.md)
     *
     * @param string|null $errorCode
     *
     * @return self
     */
    public function setErrorCode(?string $errorCode): self
    {
        $this->initialized['errorCode'] = true;
        $this->errorCode = $errorCode;
        return $this;
    }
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
     * With 429, the limit that was reached
     *
     * @return string|null
     */
    public function getLimiter(): ?string
    {
        return $this->limiter;
    }
    /**
     * With 429, the limit that was reached
     *
     * @param string|null $limiter
     *
     * @return self
     */
    public function setLimiter(?string $limiter): self
    {
        $this->initialized['limiter'] = true;
        $this->limiter = $limiter;
        return $this;
    }
    /**
     * With `required_action`, what the user must do first
     *
     * @return list<string>|null
     */
    public function getActions(): ?array
    {
        return $this->actions;
    }
    /**
     * With `required_action`, what the user must do first
     *
     * @param list<string>|null $actions
     *
     * @return self
     */
    public function setActions(?array $actions): self
    {
        $this->initialized['actions'] = true;
        $this->actions = $actions;
        return $this;
    }
    public function definedProperties(): array
    {
        return ['error' => ['error', 'getError', 'setError'], 'errorDescription' => ['error_description', 'getErrorDescription', 'setErrorDescription'], 'errorCode' => ['error_code', 'getErrorCode', 'setErrorCode'], 'message' => ['message', 'getMessage', 'setMessage'], 'limiter' => ['limiter', 'getLimiter', 'setLimiter'], 'actions' => ['actions', 'getActions', 'setActions']];
    }
}