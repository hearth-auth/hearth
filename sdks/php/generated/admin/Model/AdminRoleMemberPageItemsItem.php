<?php

namespace Hearth\Generated\Admin\Model;

use Hearth\Generated\Admin\Runtime\AdditionalAndPatternProperties;
use Hearth\Generated\Admin\Runtime\AdditionalPropertiesInterface;
class AdminRoleMemberPageItemsItem implements AdditionalPropertiesInterface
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
    protected $subjectType;
    /**
     * @var string|null
     */
    protected $subjectId;
    /**
     * @return string|null
     */
    public function getSubjectType(): ?string
    {
        return $this->subjectType;
    }
    /**
     * @param string|null $subjectType
     *
     * @return self
     */
    public function setSubjectType(?string $subjectType): self
    {
        $this->initialized['subjectType'] = true;
        $this->subjectType = $subjectType;
        return $this;
    }
    /**
     * @return string|null
     */
    public function getSubjectId(): ?string
    {
        return $this->subjectId;
    }
    /**
     * @param string|null $subjectId
     *
     * @return self
     */
    public function setSubjectId(?string $subjectId): self
    {
        $this->initialized['subjectId'] = true;
        $this->subjectId = $subjectId;
        return $this;
    }
    public function definedProperties(): array
    {
        return ['subjectType' => ['subject_type', 'getSubjectType', 'setSubjectType'], 'subjectId' => ['subject_id', 'getSubjectId', 'setSubjectId']];
    }
}