<?php

namespace Hearth\Generated\Admin\Exception;

class AdminUpdateRoleConflictException extends ConflictException
{
    /**
     * @var \Psr\Http\Message\ResponseInterface
     */
    private $response;
    public function __construct(?\Psr\Http\Message\ResponseInterface $response = null)
    {
        parent::__construct('`built_in_role`: a built-in role keeps its name, its own permissions, its parent roles and its scope kind; or a role with the new name exists');
        $this->response = $response;
    }
    public function getResponse(): ?\Psr\Http\Message\ResponseInterface
    {
        return $this->response;
    }
}