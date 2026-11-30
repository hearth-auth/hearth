<?php

namespace Hearth\Generated\Admin\Exception;

class AdminClusterPromoteMemberServiceUnavailableException extends ServiceUnavailableException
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
        parent::__construct('Not in cluster mode, no leader took the call (`HEARTH_CLUSTER_UNAVAILABLE` with the add\'s message, nothing changed), or the outcome is unknown (as for an add). Retry after `Retry-After` seconds');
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