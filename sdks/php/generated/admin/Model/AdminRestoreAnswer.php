<?php

namespace Hearth\Generated\Admin\Model;

use Hearth\Generated\Admin\Runtime\AdditionalAndPatternProperties;
use Hearth\Generated\Admin\Runtime\AdditionalPropertiesInterface;
class AdminRestoreAnswer implements AdditionalPropertiesInterface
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
    protected $realmsRestored;
    /**
     * @var int|null
     */
    protected $recordsNotRestored;
    /**
     * By the name of the realm, then by the kind of record.
     *
     * @var array<string, array<string, AdminRestoreAnswerCountsItemItem>>|null
     */
    protected $counts;
    /**
     * @var list<AdminRestoreAnswerReturnedItem>|null
     */
    protected $returned;
    /**
     * @var list<AdminRestoreAnswerErrorsItem>|null
     */
    protected $errors;
    /**
     * @var list<AdminRestoreAnswerErrorsNotListedItem>|null
     */
    protected $errorsNotListed;
    /**
     * @var bool|null
     */
    protected $dryRun;
    /**
     * @return int|null
     */
    public function getRealmsRestored(): ?int
    {
        return $this->realmsRestored;
    }
    /**
     * @param int|null $realmsRestored
     *
     * @return self
     */
    public function setRealmsRestored(?int $realmsRestored): self
    {
        $this->initialized['realmsRestored'] = true;
        $this->realmsRestored = $realmsRestored;
        return $this;
    }
    /**
     * @return int|null
     */
    public function getRecordsNotRestored(): ?int
    {
        return $this->recordsNotRestored;
    }
    /**
     * @param int|null $recordsNotRestored
     *
     * @return self
     */
    public function setRecordsNotRestored(?int $recordsNotRestored): self
    {
        $this->initialized['recordsNotRestored'] = true;
        $this->recordsNotRestored = $recordsNotRestored;
        return $this;
    }
    /**
     * By the name of the realm, then by the kind of record.
     *
     * @return array<string, array<string, AdminRestoreAnswerCountsItemItem>>|null
     */
    public function getCounts(): ?iterable
    {
        return $this->counts;
    }
    /**
     * By the name of the realm, then by the kind of record.
     *
     * @param array<string, array<string, AdminRestoreAnswerCountsItemItem>>|null $counts
     *
     * @return self
     */
    public function setCounts(?iterable $counts): self
    {
        $this->initialized['counts'] = true;
        $this->counts = $counts;
        return $this;
    }
    /**
     * @return list<AdminRestoreAnswerReturnedItem>|null
     */
    public function getReturned(): ?array
    {
        return $this->returned;
    }
    /**
     * @param list<AdminRestoreAnswerReturnedItem>|null $returned
     *
     * @return self
     */
    public function setReturned(?array $returned): self
    {
        $this->initialized['returned'] = true;
        $this->returned = $returned;
        return $this;
    }
    /**
     * @return list<AdminRestoreAnswerErrorsItem>|null
     */
    public function getErrors(): ?array
    {
        return $this->errors;
    }
    /**
     * @param list<AdminRestoreAnswerErrorsItem>|null $errors
     *
     * @return self
     */
    public function setErrors(?array $errors): self
    {
        $this->initialized['errors'] = true;
        $this->errors = $errors;
        return $this;
    }
    /**
     * @return list<AdminRestoreAnswerErrorsNotListedItem>|null
     */
    public function getErrorsNotListed(): ?array
    {
        return $this->errorsNotListed;
    }
    /**
     * @param list<AdminRestoreAnswerErrorsNotListedItem>|null $errorsNotListed
     *
     * @return self
     */
    public function setErrorsNotListed(?array $errorsNotListed): self
    {
        $this->initialized['errorsNotListed'] = true;
        $this->errorsNotListed = $errorsNotListed;
        return $this;
    }
    /**
     * @return bool|null
     */
    public function getDryRun(): ?bool
    {
        return $this->dryRun;
    }
    /**
     * @param bool|null $dryRun
     *
     * @return self
     */
    public function setDryRun(?bool $dryRun): self
    {
        $this->initialized['dryRun'] = true;
        $this->dryRun = $dryRun;
        return $this;
    }
    public function definedProperties(): array
    {
        return ['realmsRestored' => ['realms_restored', 'getRealmsRestored', 'setRealmsRestored'], 'recordsNotRestored' => ['records_not_restored', 'getRecordsNotRestored', 'setRecordsNotRestored'], 'counts' => ['counts', 'getCounts', 'setCounts'], 'returned' => ['returned', 'getReturned', 'setReturned'], 'errors' => ['errors', 'getErrors', 'setErrors'], 'errorsNotListed' => ['errors_not_listed', 'getErrorsNotListed', 'setErrorsNotListed'], 'dryRun' => ['dry_run', 'getDryRun', 'setDryRun']];
    }
}