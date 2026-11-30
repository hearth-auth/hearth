<?php

namespace Hearth\Generated\Admin\Exception;

class AdminClusterAddMemberConflictException extends ConflictException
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
        parent::__construct('Refused, nothing changed: `HEARTH_CLUSTER_MEMBERSHIP_IN_PROGRESS`, `HEARTH_CLUSTER_NODE_ID_USED` or `HEARTH_CLUSTER_ADDRESS_IN_USE`');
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