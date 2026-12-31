<?php

namespace Hearth\Generated\Admin\Exception;

class IdentityAdminServiceUnsuspendRealmConflictException extends ConflictException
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
        parent::__construct('The realm is archived or being deleted (HEARTH_REALM_ARCHIVED), a backup restore works on it (HEARTH_REALM_RESTORE_RUNNING), or an import into it did not finish (HEARTH_REALM_IMPORT_UNFINISHED)');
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