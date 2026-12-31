<?php

namespace Hearth\Generated\Admin\Exception;

class AdminDeleteCrossRealmPolicyNotFoundException extends NotFoundException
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
        parent::__construct('The policy does not exist');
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