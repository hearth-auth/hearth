<?php

namespace Hearth\Generated\Admin\Model;

use Hearth\Generated\Admin\Runtime\AdditionalAndPatternProperties;
use Hearth\Generated\Admin\Runtime\AdditionalPropertiesInterface;
class AdminEmailTemplateDefault implements AdditionalPropertiesInterface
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
    protected $subject;
    /**
     * @var string|null
     */
    protected $htmlBody;
    /**
     * @var string|null
     */
    protected $textBody;
    /**
     * @return string|null
     */
    public function getSubject(): ?string
    {
        return $this->subject;
    }
    /**
     * @param string|null $subject
     *
     * @return self
     */
    public function setSubject(?string $subject): self
    {
        $this->initialized['subject'] = true;
        $this->subject = $subject;
        return $this;
    }
    /**
     * @return string|null
     */
    public function getHtmlBody(): ?string
    {
        return $this->htmlBody;
    }
    /**
     * @param string|null $htmlBody
     *
     * @return self
     */
    public function setHtmlBody(?string $htmlBody): self
    {
        $this->initialized['htmlBody'] = true;
        $this->htmlBody = $htmlBody;
        return $this;
    }
    /**
     * @return string|null
     */
    public function getTextBody(): ?string
    {
        return $this->textBody;
    }
    /**
     * @param string|null $textBody
     *
     * @return self
     */
    public function setTextBody(?string $textBody): self
    {
        $this->initialized['textBody'] = true;
        $this->textBody = $textBody;
        return $this;
    }
    public function definedProperties(): array
    {
        return ['subject' => ['subject', 'getSubject', 'setSubject'], 'htmlBody' => ['html_body', 'getHtmlBody', 'setHtmlBody'], 'textBody' => ['text_body', 'getTextBody', 'setTextBody']];
    }
}