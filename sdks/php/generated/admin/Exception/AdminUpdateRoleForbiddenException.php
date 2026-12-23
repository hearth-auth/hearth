<?php

namespace Hearth\Generated\Admin\Exception;

class AdminUpdateRoleForbiddenException extends ForbiddenException
{
    /**
     * @var \Psr\Http\Message\ResponseInterface
     */
    private $response;
    public function __construct(?\Psr\Http\Message\ResponseInterface $response = null)
    {
        parent::__construct('The role would hold permissions the caller lacks, or the change takes an admin permission from somebody who outranks the caller, or takes such a holder over a token limit');
        $this->response = $response;
    }
    public function getResponse(): ?\Psr\Http\Message\ResponseInterface
    {
        return $this->response;
    }
}