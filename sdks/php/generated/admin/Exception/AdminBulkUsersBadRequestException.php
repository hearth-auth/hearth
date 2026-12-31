<?php

namespace Hearth\Generated\Admin\Exception;

class AdminBulkUsersBadRequestException extends BadRequestException
{
    /**
     * @var \Hearth\Generated\Admin\Model\RpcStatus
     */
    private $rpcStatus;
    /**
     * @var \Psr\Http\Message\ResponseInterface
     */
    private $response;
    public function __construct(\Hearth\Generated\Admin\Model\RpcStatus $rpcStatus, \Psr\Http\Message\ResponseInterface $response)
    {
        parent::__construct('The operation is not known, or a user ID is not valid. Nothing was changed');
        $this->rpcStatus = $rpcStatus;
        $this->response = $response;
    }
    public function getRpcStatus(): \Hearth\Generated\Admin\Model\RpcStatus
    {
        return $this->rpcStatus;
    }
    public function getResponse(): \Psr\Http\Message\ResponseInterface
    {
        return $this->response;
    }
}