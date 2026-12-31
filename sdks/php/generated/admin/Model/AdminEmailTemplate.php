<?php

namespace Hearth\Generated\Admin\Model;

use Hearth\Generated\Admin\Runtime\AdditionalAndPatternProperties;
use Hearth\Generated\Admin\Runtime\AdditionalPropertiesInterface;
class AdminEmailTemplate implements AdditionalPropertiesInterface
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
     * @var AdminEmailTemplateDefault|null
     */
    protected $default;
    /**
     * @return AdminEmailTemplateDefault|null
     */
    public function getDefault(): ?AdminEmailTemplateDefault
    {
        return $this->default;
    }
    /**
     * @param AdminEmailTemplateDefault|null $default
     *
     * @return self
     */
    public function setDefault(?AdminEmailTemplateDefault $default): self
    {
        $this->initialized['default'] = true;
        $this->default = $default;
        return $this;
    }
    public function definedProperties(): array
    {
        return ['default' => ['default', 'getDefault', 'setDefault']];
    }
}