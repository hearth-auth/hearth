<?php

namespace Hearth\Generated\Admin\Model;

use Hearth\Generated\Admin\Runtime\AdditionalAndPatternProperties;
use Hearth\Generated\Admin\Runtime\AdditionalPropertiesInterface;
class AdminRealmsIdReplaceSamlKeyPostResponse200 implements AdditionalPropertiesInterface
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
    protected $action;
    /**
     * @var string|null
     */
    protected $step;
    /**
     * SHA-256 fingerprint of the new certificate, in hex
     *
     * @var string|null
     */
    protected $newCertificateSha256;
    /**
     * @return string|null
     */
    public function getAction(): ?string
    {
        return $this->action;
    }
    /**
     * @param string|null $action
     *
     * @return self
     */
    public function setAction(?string $action): self
    {
        $this->initialized['action'] = true;
        $this->action = $action;
        return $this;
    }
    /**
     * @return string|null
     */
    public function getStep(): ?string
    {
        return $this->step;
    }
    /**
     * @param string|null $step
     *
     * @return self
     */
    public function setStep(?string $step): self
    {
        $this->initialized['step'] = true;
        $this->step = $step;
        return $this;
    }
    /**
     * SHA-256 fingerprint of the new certificate, in hex
     *
     * @return string|null
     */
    public function getNewCertificateSha256(): ?string
    {
        return $this->newCertificateSha256;
    }
    /**
     * SHA-256 fingerprint of the new certificate, in hex
     *
     * @param string|null $newCertificateSha256
     *
     * @return self
     */
    public function setNewCertificateSha256(?string $newCertificateSha256): self
    {
        $this->initialized['newCertificateSha256'] = true;
        $this->newCertificateSha256 = $newCertificateSha256;
        return $this;
    }
    public function definedProperties(): array
    {
        return ['action' => ['action', 'getAction', 'setAction'], 'step' => ['step', 'getStep', 'setStep'], 'newCertificateSha256' => ['new_certificate_sha256', 'getNewCertificateSha256', 'setNewCertificateSha256']];
    }
}