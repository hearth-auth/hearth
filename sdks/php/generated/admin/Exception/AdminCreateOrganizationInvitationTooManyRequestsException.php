<?php

namespace Hearth\Generated\Admin\Exception;

class AdminCreateOrganizationInvitationTooManyRequestsException extends TooManyRequestsException
{
    /**
     * @var \Psr\Http\Message\ResponseInterface
     */
    private $response;
    public function __construct(?\Psr\Http\Message\ResponseInterface $response = null)
    {
        parent::__construct('The outbound email limit is reached; no invitation was made');
        $this->response = $response;
    }
    public function getResponse(): ?\Psr\Http\Message\ResponseInterface
    {
        return $this->response;
    }
}