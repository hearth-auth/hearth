<?php

namespace Hearth\Generated\Admin\Exception;

class AdminExportUsersTooManyRequestsException extends TooManyRequestsException
{
    /**
     * @var \Psr\Http\Message\ResponseInterface
     */
    private $response;
    public function __construct(?\Psr\Http\Message\ResponseInterface $response = null)
    {
        parent::__construct('More exports in the last hour than `security.backup.export_rate_limit` allows');
        $this->response = $response;
    }
    public function getResponse(): ?\Psr\Http\Message\ResponseInterface
    {
        return $this->response;
    }
}