<?php

namespace Hearth\Generated\Admin\Model;

use Hearth\Generated\Admin\Runtime\AdditionalAndPatternProperties;
use Hearth\Generated\Admin\Runtime\AdditionalPropertiesInterface;
class AdminRealmBrandingEmailBranding implements AdditionalPropertiesInterface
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
    protected $accentColor;
    /**
     * @var string|null
     */
    protected $supportEmail;
    /**
     * @var string|null
     */
    protected $customFooterText;
    /**
     * @return string|null
     */
    public function getAccentColor(): ?string
    {
        return $this->accentColor;
    }
    /**
     * @param string|null $accentColor
     *
     * @return self
     */
    public function setAccentColor(?string $accentColor): self
    {
        $this->initialized['accentColor'] = true;
        $this->accentColor = $accentColor;
        return $this;
    }
    /**
     * @return string|null
     */
    public function getSupportEmail(): ?string
    {
        return $this->supportEmail;
    }
    /**
     * @param string|null $supportEmail
     *
     * @return self
     */
    public function setSupportEmail(?string $supportEmail): self
    {
        $this->initialized['supportEmail'] = true;
        $this->supportEmail = $supportEmail;
        return $this;
    }
    /**
     * @return string|null
     */
    public function getCustomFooterText(): ?string
    {
        return $this->customFooterText;
    }
    /**
     * @param string|null $customFooterText
     *
     * @return self
     */
    public function setCustomFooterText(?string $customFooterText): self
    {
        $this->initialized['customFooterText'] = true;
        $this->customFooterText = $customFooterText;
        return $this;
    }
    public function definedProperties(): array
    {
        return ['accentColor' => ['accent_color', 'getAccentColor', 'setAccentColor'], 'supportEmail' => ['support_email', 'getSupportEmail', 'setSupportEmail'], 'customFooterText' => ['custom_footer_text', 'getCustomFooterText', 'setCustomFooterText']];
    }
}