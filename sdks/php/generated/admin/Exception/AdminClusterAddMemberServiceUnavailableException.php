<?php

namespace Hearth\Generated\Admin\Exception;

class AdminClusterAddMemberServiceUnavailableException extends ServiceUnavailableException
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
        parent::__construct('Not in cluster mode; no leader took the call, or the leader is still building the snapshot a new learner needs (`HEARTH_CLUSTER_UNAVAILABLE`, nothing changed: retry); or the change was proposed and its outcome is unknown (`HEARTH_CLUSTER_MEMBERSHIP_OUTCOME_UNKNOWN`: read the members before a retry). Retry after `Retry-After` seconds');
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