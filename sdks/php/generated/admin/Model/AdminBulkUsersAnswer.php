<?php

namespace Hearth\Generated\Admin\Model;

use Hearth\Generated\Admin\Runtime\AdditionalAndPatternProperties;
use Hearth\Generated\Admin\Runtime\AdditionalPropertiesInterface;
class AdminBulkUsersAnswer implements AdditionalPropertiesInterface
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
     * One result for each entry, in the order of the request; left out when there is none.
     *
     * @var list<AdminBulkUserResult>|null
     */
    protected $results;
    /**
     * One result for each entry, in the order of the request; left out when there is none.
     *
     * @return list<AdminBulkUserResult>|null
     */
    public function getResults(): ?array
    {
        return $this->results;
    }
    /**
     * One result for each entry, in the order of the request; left out when there is none.
     *
     * @param list<AdminBulkUserResult>|null $results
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
        return ['results' => ['results', 'getResults', 'setResults']];
    }
}