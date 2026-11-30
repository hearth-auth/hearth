<?php

namespace Hearth\Generated\Admin\Exception;

class AdminClusterReplaceMemberConflictException extends ConflictException
{
    /**
     * @var \Hearth\Generated\Admin\Model\AdminClusterError
     */
    private $adminClusterError;
    /**
     * @var \Psr\Http\Message\ResponseInterface
     */
    private $response;
    public function __construct(\Hearth\Generated\Admin\Model\AdminClusterError $adminClusterError, \Psr\Http\Message\ResponseInterface $response)
    {
        parent::__construct('Refused, nothing changed: `HEARTH_CLUSTER_MEMBERSHIP_IN_PROGRESS`, `HEARTH_CLUSTER_NO_QUORUM_AFTER_CHANGE`, `HEARTH_CLUSTER_LEARNER_NOT_READY` (with `reason`), `HEARTH_CLUSTER_TARGET_IS_LEADER`, or `HEARTH_CLUSTER_WRONG_ROLE` (`node_id` is not a voter, or `new_node_id` not a learner)');
        $this->adminClusterError = $adminClusterError;
        $this->response = $response;
    }
    public function getAdminClusterError(): \Hearth\Generated\Admin\Model\AdminClusterError
    {
        return $this->adminClusterError;
    }
    public function getResponse(): \Psr\Http\Message\ResponseInterface
    {
        return $this->response;
    }
}