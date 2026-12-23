<?php

namespace Hearth\Generated\Admin\Exception;

class AdminBackupRestoreInsufficientStorageException extends InsufficientStorageException
{
    /**
     * @var \Psr\Http\Message\ResponseInterface
     */
    private $response;
    public function __construct(?\Psr\Http\Message\ResponseInterface $response = null)
    {
        parent::__construct('The server has too little free space for the uploaded archive');
        $this->response = $response;
    }
    public function getResponse(): ?\Psr\Http\Message\ResponseInterface
    {
        return $this->response;
    }
}