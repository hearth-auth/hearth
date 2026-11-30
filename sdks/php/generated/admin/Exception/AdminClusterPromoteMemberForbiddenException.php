<?php

namespace Hearth\Generated\Admin\Exception;

class AdminClusterPromoteMemberForbiddenException extends ForbiddenException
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
        parent::__construct('Not a `hearth.admin` of the system realm');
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