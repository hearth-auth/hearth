<?php

namespace Hearth\Generated\Admin\Endpoint;

class AdminUpdateRole extends \Hearth\Generated\Admin\Runtime\Client\BaseEndpoint implements \Hearth\Generated\Admin\Runtime\Client\Endpoint
{
    protected $id;
    /**
     * Absent fields are unchanged; `description` null clears it.
     * @param string $id
     * @param null|\Hearth\Generated\Admin\Model\AdminUpdateRoleRequest $requestBody
     */
    public function __construct(string $id, ?\Hearth\Generated\Admin\Model\AdminUpdateRoleRequest $requestBody = null)
    {
        $this->id = $id;
        $this->body = $requestBody;
    }
    use \Hearth\Generated\Admin\Runtime\Client\EndpointTrait;
    public function getMethod(): string
    {
        return 'PATCH';
    }
    public function getUri(): string
    {
        return str_replace(['{id}'], [rawurlencode($this->id)], '/admin/roles/{id}');
    }
    public function getBody(\Symfony\Component\Serializer\SerializerInterface $serializer, $streamFactory = null): array
    {
        if ($this->body instanceof \Hearth\Generated\Admin\Model\AdminUpdateRoleRequest) {
            return [['Content-Type' => ['application/json']], \Hearth\Generated\Admin\Runtime\Client\JsonPayload::encode($serializer, $this->body)];
        }
        return [[], null];
    }
    public function getExtraHeaders(): array
    {
        return ['Accept' => ['application/json']];
    }
    /**
     * {@inheritdoc}
     *
     * @throws \Hearth\Generated\Admin\Exception\AdminUpdateRoleBadRequestException
     * @throws \Hearth\Generated\Admin\Exception\AdminUpdateRoleForbiddenException
     * @throws \Hearth\Generated\Admin\Exception\AdminUpdateRoleNotFoundException
     * @throws \Hearth\Generated\Admin\Exception\AdminUpdateRoleConflictException
     * @throws \Hearth\Generated\Admin\Exception\AdminUpdateRoleRequestEntityTooLargeException
     *
     * @return null|\Hearth\Generated\Admin\Model\AdminRole
     */
    protected function transformResponseBody(\Psr\Http\Message\ResponseInterface $response, \Symfony\Component\Serializer\SerializerInterface $serializer, ?string $contentType = null)
    {
        $status = $response->getStatusCode();
        $body = (string) $response->getBody();
        if (is_null($contentType) === false && (200 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            return $serializer->deserialize($body, 'Hearth\Generated\Admin\Model\AdminRole', 'json');
        }
        if (400 === $status) {
            throw new \Hearth\Generated\Admin\Exception\AdminUpdateRoleBadRequestException($response);
        }
        if (403 === $status) {
            throw new \Hearth\Generated\Admin\Exception\AdminUpdateRoleForbiddenException($response);
        }
        if (404 === $status) {
            throw new \Hearth\Generated\Admin\Exception\AdminUpdateRoleNotFoundException($response);
        }
        if (409 === $status) {
            throw new \Hearth\Generated\Admin\Exception\AdminUpdateRoleConflictException($response);
        }
        if (413 === $status) {
            throw new \Hearth\Generated\Admin\Exception\AdminUpdateRoleRequestEntityTooLargeException($response);
        }
    }
    public function getAuthenticationScopes(): array
    {
        return [];
    }
}