<?php

namespace Hearth\Generated\Admin\Endpoint;

class AdminRemoveOrganizationMember extends \Hearth\Generated\Admin\Runtime\Client\BaseEndpoint implements \Hearth\Generated\Admin\Runtime\Client\Endpoint
{
    protected $id;
    protected $user_id;
    /**
     * The roles that the user held in this organization go too.
     * @param string $id
     * @param string $userId
     */
    public function __construct(string $id, string $userId)
    {
        $this->id = $id;
        $this->user_id = $userId;
    }
    use \Hearth\Generated\Admin\Runtime\Client\EndpointTrait;
    public function getMethod(): string
    {
        return 'DELETE';
    }
    public function getUri(): string
    {
        return str_replace(['{id}', '{user_id}'], [rawurlencode($this->id), rawurlencode($this->user_id)], '/admin/organizations/{id}/members/{user_id}');
    }
    public function getBody(\Symfony\Component\Serializer\SerializerInterface $serializer, $streamFactory = null): array
    {
        return [[], null];
    }
    /**
     * {@inheritdoc}
     *
     * @throws \Hearth\Generated\Admin\Exception\AdminRemoveOrganizationMemberForbiddenException
     * @throws \Hearth\Generated\Admin\Exception\AdminRemoveOrganizationMemberNotFoundException
     * @throws \Hearth\Generated\Admin\Exception\AdminRemoveOrganizationMemberConflictException
     *
     * @return null
     */
    protected function transformResponseBody(\Psr\Http\Message\ResponseInterface $response, \Symfony\Component\Serializer\SerializerInterface $serializer, ?string $contentType = null)
    {
        $status = $response->getStatusCode();
        $body = (string) $response->getBody();
        if (204 === $status) {
            return null;
        }
        if (403 === $status) {
            throw new \Hearth\Generated\Admin\Exception\AdminRemoveOrganizationMemberForbiddenException($response);
        }
        if (404 === $status) {
            throw new \Hearth\Generated\Admin\Exception\AdminRemoveOrganizationMemberNotFoundException($response);
        }
        if (409 === $status) {
            throw new \Hearth\Generated\Admin\Exception\AdminRemoveOrganizationMemberConflictException($response);
        }
    }
    public function getAuthenticationScopes(): array
    {
        return [];
    }
}