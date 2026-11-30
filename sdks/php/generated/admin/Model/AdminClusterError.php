<?php

namespace Hearth\Generated\Admin\Model;

class AdminClusterError
{
    /**
     * @var array
     */
    protected $initialized = [];
    public function isInitialized($property): bool
    {
        return array_key_exists($property, $this->initialized);
    }
    /**
     * What went wrong, for a person.
     *
     * @var string|null
     */
    protected $error;
    /**
     * A stable code (docs/guides/error-codes.md): `HEARTH_INVALID_INPUT`, or a `HEARTH_CLUSTER_*` code. Absent on a single node and on a 403.
     *
     * @var string|null
     */
    protected $errorCode;
    /**
     * @var string|null
     */
    protected $errorDescription;
    /**
     * With `HEARTH_CLUSTER_LEARNER_NOT_READY`: why the learner may not become a voter. `not_caught_up` clears as it catches up; the others need the learner restarted with the right node ID, cluster, build or key-encryption key.
     *
     * @var string|null
     */
    protected $reason;
    /**
     * With `HEARTH_CLUSTER_WRONG_ROLE`, the node that does not have the role.
     *
     * @var int|null
     */
    protected $nodeId;
    /**
     * What went wrong, for a person.
     *
     * @return string|null
     */
    public function getError(): ?string
    {
        return $this->error;
    }
    /**
     * What went wrong, for a person.
     *
     * @param string|null $error
     *
     * @return self
     */
    public function setError(?string $error): self
    {
        $this->initialized['error'] = true;
        $this->error = $error;
        return $this;
    }
    /**
     * A stable code (docs/guides/error-codes.md): `HEARTH_INVALID_INPUT`, or a `HEARTH_CLUSTER_*` code. Absent on a single node and on a 403.
     *
     * @return string|null
     */
    public function getErrorCode(): ?string
    {
        return $this->errorCode;
    }
    /**
     * A stable code (docs/guides/error-codes.md): `HEARTH_INVALID_INPUT`, or a `HEARTH_CLUSTER_*` code. Absent on a single node and on a 403.
     *
     * @param string|null $errorCode
     *
     * @return self
     */
    public function setErrorCode(?string $errorCode): self
    {
        $this->initialized['errorCode'] = true;
        $this->errorCode = $errorCode;
        return $this;
    }
    /**
     * @return string|null
     */
    public function getErrorDescription(): ?string
    {
        return $this->errorDescription;
    }
    /**
     * @param string|null $errorDescription
     *
     * @return self
     */
    public function setErrorDescription(?string $errorDescription): self
    {
        $this->initialized['errorDescription'] = true;
        $this->errorDescription = $errorDescription;
        return $this;
    }
    /**
     * With `HEARTH_CLUSTER_LEARNER_NOT_READY`: why the learner may not become a voter. `not_caught_up` clears as it catches up; the others need the learner restarted with the right node ID, cluster, build or key-encryption key.
     *
     * @return string|null
     */
    public function getReason(): ?string
    {
        return $this->reason;
    }
    /**
     * With `HEARTH_CLUSTER_LEARNER_NOT_READY`: why the learner may not become a voter. `not_caught_up` clears as it catches up; the others need the learner restarted with the right node ID, cluster, build or key-encryption key.
     *
     * @param string|null $reason
     *
     * @return self
     */
    public function setReason(?string $reason): self
    {
        $this->initialized['reason'] = true;
        $this->reason = $reason;
        return $this;
    }
    /**
     * With `HEARTH_CLUSTER_WRONG_ROLE`, the node that does not have the role.
     *
     * @return int|null
     */
    public function getNodeId(): ?int
    {
        return $this->nodeId;
    }
    /**
     * With `HEARTH_CLUSTER_WRONG_ROLE`, the node that does not have the role.
     *
     * @param int|null $nodeId
     *
     * @return self
     */
    public function setNodeId(?int $nodeId): self
    {
        $this->initialized['nodeId'] = true;
        $this->nodeId = $nodeId;
        return $this;
    }
}