<?php

namespace Hearth\Generated\Admin\Exception;

class AdminClusterListMembersServiceUnavailableException extends ServiceUnavailableException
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
        parent::__construct('Not in cluster mode, or no leader answered (`HEARTH_CLUSTER_UNAVAILABLE`); retry after `Retry-After` seconds');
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