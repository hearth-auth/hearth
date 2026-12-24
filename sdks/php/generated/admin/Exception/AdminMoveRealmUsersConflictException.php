<?php

namespace Hearth\Generated\Admin\Exception;

class AdminMoveRealmUsersConflictException extends ConflictException
{
    /**
     * @var \Psr\Http\Message\ResponseInterface
     */
    private $response;
    public function __construct(?\Psr\Http\Message\ResponseInterface $response = null)
    {
        parent::__construct('Nothing was moved: the source realm is in use, the destination realm is not active, users exist there already, a move to another realm is half way, or the server is or was a cluster node');
        $this->response = $response;
    }
    public function getResponse(): ?\Psr\Http\Message\ResponseInterface
    {
        return $this->response;
    }
}