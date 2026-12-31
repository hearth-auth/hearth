<?php

namespace Hearth\Generated\Admin\Endpoint;

class AdminRevokeOrganizationInvitation extends \Hearth\Generated\Admin\Runtime\Client\BaseEndpoint implements \Hearth\Generated\Admin\Runtime\Client\Endpoint
{
    protected $id;
    protected $invitation_id;
    /**
     * @param string $id
     * @param string $invitationId
     */
    public function __construct(string $id, string $invitationId)
    {
        $this->id = $id;
        $this->invitation_id = $invitationId;
    }
    use \Hearth\Generated\Admin\Runtime\Client\EndpointTrait;
    public function getMethod(): string
    {
        return 'DELETE';
    }
    public function getUri(): string
    {
        return str_replace(['{id}', '{invitation_id}'], [rawurlencode($this->id), rawurlencode($this->invitation_id)], '/admin/organizations/{id}/invitations/{invitation_id}');
    }
    public function getBody(\Symfony\Component\Serializer\SerializerInterface $serializer, $streamFactory = null): array
    {
        return [[], null];
    }
    /**
     * {@inheritdoc}
     *
     * @throws \Hearth\Generated\Admin\Exception\AdminRevokeOrganizationInvitationNotFoundException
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
        if (404 === $status) {
            throw new \Hearth\Generated\Admin\Exception\AdminRevokeOrganizationInvitationNotFoundException($response);
        }
    }
    public function getAuthenticationScopes(): array
    {
        return [];
    }
}