<?php

namespace Hearth\Generated\Admin\Exception;

class AdminBackupRestoreConflictException extends ConflictException
{
    /**
     * @var \Psr\Http\Message\ResponseInterface
     */
    private $response;
    public function __construct(?\Psr\Http\Message\ResponseInterface $response = null)
    {
        parent::__construct('A realm of the archive cannot be restored now: it is live, being deleted, already restored by this archive (mode=overwrite), or another restore of it runs. When a part of the archive was restored, the body holds the same fields as the 200 answer');
        $this->response = $response;
    }
    public function getResponse(): ?\Psr\Http\Message\ResponseInterface
    {
        return $this->response;
    }
}