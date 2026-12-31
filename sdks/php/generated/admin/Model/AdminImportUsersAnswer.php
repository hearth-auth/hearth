<?php

namespace Hearth\Generated\Admin\Model;

use Hearth\Generated\Admin\Runtime\AdditionalAndPatternProperties;
use Hearth\Generated\Admin\Runtime\AdditionalPropertiesInterface;
class AdminImportUsersAnswer implements AdditionalPropertiesInterface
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
     * @var int|null
     */
    protected $imported;
    /**
     * @var int|null
     */
    protected $failed;
    /**
     * @var int|null
     */
    protected $total;
    /**
     * @var list<AdminImportUsersAnswerResultsItem>|null
     */
    protected $results;
    /**
     * @return int|null
     */
    public function getImported(): ?int
    {
        return $this->imported;
    }
    /**
     * @param int|null $imported
     *
     * @return self
     */
    public function setImported(?int $imported): self
    {
        $this->initialized['imported'] = true;
        $this->imported = $imported;
        return $this;
    }
    /**
     * @return int|null
     */
    public function getFailed(): ?int
    {
        return $this->failed;
    }
    /**
     * @param int|null $failed
     *
     * @return self
     */
    public function setFailed(?int $failed): self
    {
        $this->initialized['failed'] = true;
        $this->failed = $failed;
        return $this;
    }
    /**
     * @return int|null
     */
    public function getTotal(): ?int
    {
        return $this->total;
    }
    /**
     * @param int|null $total
     *
     * @return self
     */
    public function setTotal(?int $total): self
    {
        $this->initialized['total'] = true;
        $this->total = $total;
        return $this;
    }
    /**
     * @return list<AdminImportUsersAnswerResultsItem>|null
     */
    public function getResults(): ?array
    {
        return $this->results;
    }
    /**
     * @param list<AdminImportUsersAnswerResultsItem>|null $results
     *
     * @return self
     */
    public function setResults(?array $results): self
    {
        $this->initialized['results'] = true;
        $this->results = $results;
        return $this;
    }
    public function definedProperties(): array
    {
        return ['imported' => ['imported', 'getImported', 'setImported'], 'failed' => ['failed', 'getFailed', 'setFailed'], 'total' => ['total', 'getTotal', 'setTotal'], 'results' => ['results', 'getResults', 'setResults']];
    }
}