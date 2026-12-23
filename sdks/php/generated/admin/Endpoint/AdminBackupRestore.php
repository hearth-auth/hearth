<?php

namespace Hearth\Generated\Admin\Endpoint;

class AdminBackupRestore extends \Hearth\Generated\Admin\Runtime\Client\BaseEndpoint implements \Hearth\Generated\Admin\Runtime\Client\Endpoint
{
    /**
     * @param null|string|resource|\Psr\Http\Message\StreamInterface $requestBody
     */
    public function __construct($requestBody = null)
    {
        $this->body = $requestBody;
    }
    use \Hearth\Generated\Admin\Runtime\Client\EndpointTrait;
    public function getMethod(): string
    {
        return 'POST';
    }
    public function getUri(): string
    {
        return '/admin/backup/restore';
    }
    public function getBody(\Symfony\Component\Serializer\SerializerInterface $serializer, $streamFactory = null): array
    {
        if (is_string($this->body) or is_resource($this->body) or $this->body instanceof \Psr\Http\Message\StreamInterface) {
            return [['Content-Type' => ['application/octet-stream']], $this->body];
        }
        return [[], null];
    }
    /**
     * {@inheritdoc}
     *
     * @throws \Hearth\Generated\Admin\Exception\AdminBackupRestoreConflictException
     * @throws \Hearth\Generated\Admin\Exception\AdminBackupRestoreServiceUnavailableException
     * @throws \Hearth\Generated\Admin\Exception\AdminBackupRestoreInsufficientStorageException
     *
     * @return null
     */
    protected function transformResponseBody(\Psr\Http\Message\ResponseInterface $response, \Symfony\Component\Serializer\SerializerInterface $serializer, ?string $contentType = null)
    {
        $status = $response->getStatusCode();
        $body = (string) $response->getBody();
        if (200 === $status) {
            return null;
        }
        if (409 === $status) {
            throw new \Hearth\Generated\Admin\Exception\AdminBackupRestoreConflictException($response);
        }
        if (503 === $status) {
            throw new \Hearth\Generated\Admin\Exception\AdminBackupRestoreServiceUnavailableException($response);
        }
        if (507 === $status) {
            throw new \Hearth\Generated\Admin\Exception\AdminBackupRestoreInsufficientStorageException($response);
        }
    }
    public function getAuthenticationScopes(): array
    {
        return [];
    }
}