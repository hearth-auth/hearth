<?php

namespace Hearth\Generated\Admin\Exception;

class AdminListAuditEventsBadRequestException extends BadRequestException
{
    /**
     * @var \Psr\Http\Message\ResponseInterface
     */
    private $response;
    public function __construct(?\Psr\Http\Message\ResponseInterface $response = null)
    {
        parent::__construct('`start_time` is after `end_time`, a parameter or the action name is unknown, or two accounts have the address in `actor`');
        $this->response = $response;
    }
    public function getResponse(): ?\Psr\Http\Message\ResponseInterface
    {
        return $this->response;
    }
}