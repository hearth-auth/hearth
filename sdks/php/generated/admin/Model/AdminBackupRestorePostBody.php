<?php

namespace Hearth\Generated\Admin\Model;

use Hearth\Generated\Admin\Runtime\AdditionalAndPatternProperties;
use Hearth\Generated\Admin\Runtime\AdditionalPropertiesInterface;
class AdminBackupRestorePostBody implements AdditionalPropertiesInterface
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
     * The archive
     *
     * @var string|resource|\Psr\Http\Message\StreamInterface|null
     */
    protected $file;
    /**
     * The archive
     *
     * @return string|resource|\Psr\Http\Message\StreamInterface|null
     */
    public function getFile()
    {
        return $this->file;
    }
    /**
     * The archive
     *
     * @param string|resource|\Psr\Http\Message\StreamInterface|null $file
     *
     * @return self
     */
    public function setFile($file): self
    {
        $this->initialized['file'] = true;
        $this->file = $file;
        return $this;
    }
    public function definedProperties(): array
    {
        return ['file' => ['file', 'getFile', 'setFile']];
    }
}