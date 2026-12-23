<?php

namespace Hearth\Generated\Admin\Exception;

class IdentityAdminServiceUnsuspendRealmConflictException extends ConflictException
{
    /**
     * @var \Psr\Http\Message\ResponseInterface
     */
    private $response;
    public function __construct(?\Psr\Http\Message\ResponseInterface $response = null)
    {
        parent::__construct('The realm is archived or being deleted (HEARTH_REALM_ARCHIVED), or a backup restore works on it (HEARTH_REALM_RESTORE_RUNNING)');
        $this->response = $response;
    }
    public function getResponse(): ?\Psr\Http\Message\ResponseInterface
    {
        return $this->response;
    }
}