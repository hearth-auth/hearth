<?php

namespace Hearth\Generated\Admin\Exception;

abstract class InsufficientStorageException extends \RuntimeException implements ServerException, WithResponseInterface
{
    public function __construct(string $message)
    {
        parent::__construct($message, 507);
    }
}