<?php

namespace Hearth\Generated\Admin\Model;

use Hearth\Generated\Admin\Runtime\AdditionalAndPatternProperties;
use Hearth\Generated\Admin\Runtime\AdditionalPropertiesInterface;
class AdminRealmBranding implements AdditionalPropertiesInterface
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
    protected $logoUrl;
    /**
     * @var string|null
     */
    protected $primaryColor;
    /**
     * @var AdminRealmBrandingEmailBranding|null
     */
    protected $emailBranding;
    /**
     * @return string|null
     */
    public function getLogoUrl(): ?string
    {
        return $this->logoUrl;
    }
    /**
     * @param string|null $logoUrl
     *
     * @return self
     */
    public function setLogoUrl(?string $logoUrl): self
    {
        $this->initialized['logoUrl'] = true;
        $this->logoUrl = $logoUrl;
        return $this;
    }
    /**
     * @return string|null
     */
    public function getPrimaryColor(): ?string
    {
        return $this->primaryColor;
    }
    /**
     * @param string|null $primaryColor
     *
     * @return self
     */
    public function setPrimaryColor(?string $primaryColor): self
    {
        $this->initialized['primaryColor'] = true;
        $this->primaryColor = $primaryColor;
        return $this;
    }
    /**
     * @return AdminRealmBrandingEmailBranding|null
     */
    public function getEmailBranding(): ?AdminRealmBrandingEmailBranding
    {
        return $this->emailBranding;
    }
    /**
     * @param AdminRealmBrandingEmailBranding|null $emailBranding
     *
     * @return self
     */
    public function setEmailBranding(?AdminRealmBrandingEmailBranding $emailBranding): self
    {
        $this->initialized['emailBranding'] = true;
        $this->emailBranding = $emailBranding;
        return $this;
    }
    public function definedProperties(): array
    {
        return ['logoUrl' => ['logo_url', 'getLogoUrl', 'setLogoUrl'], 'primaryColor' => ['primary_color', 'getPrimaryColor', 'setPrimaryColor'], 'emailBranding' => ['email_branding', 'getEmailBranding', 'setEmailBranding']];
    }
}