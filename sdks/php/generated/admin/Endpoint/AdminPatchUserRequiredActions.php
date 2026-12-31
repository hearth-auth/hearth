<?php

namespace Hearth\Generated\Admin\Endpoint;

class AdminPatchUserRequiredActions extends \Hearth\Generated\Admin\Runtime\Client\BaseEndpoint implements \Hearth\Generated\Admin\Runtime\Client\Endpoint
{
    protected $realm_id;
    protected $user_id;
    /**
     * @param string $realmId
     * @param string $userId
     * @param null|\Hearth\Generated\Admin\Model\AdminRealmsRealmIdUsersUserIdRequiredActionsPatchBody $requestBody
     */
    public function __construct(string $realmId, string $userId, ?\Hearth\Generated\Admin\Model\AdminRealmsRealmIdUsersUserIdRequiredActionsPatchBody $requestBody = null)
    {
        $this->realm_id = $realmId;
        $this->user_id = $userId;
        $this->body = $requestBody;
    }
    use \Hearth\Generated\Admin\Runtime\Client\EndpointTrait;
    public function getMethod(): string
    {
        return 'PATCH';
    }
    public function getUri(): string
    {
        return str_replace(['{realm_id}', '{user_id}'], [rawurlencode($this->realm_id), rawurlencode($this->user_id)], '/admin/realms/{realm_id}/users/{user_id}/required-actions');
    }
    public function getBody(\Symfony\Component\Serializer\SerializerInterface $serializer, $streamFactory = null): array
    {
        if ($this->body instanceof \Hearth\Generated\Admin\Model\AdminRealmsRealmIdUsersUserIdRequiredActionsPatchBody) {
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
     * @throws \Hearth\Generated\Admin\Exception\AdminPatchUserRequiredActionsBadRequestException
     * @throws \Hearth\Generated\Admin\Exception\AdminPatchUserRequiredActionsUnauthorizedException
     *
     * @return null|\Hearth\Generated\Admin\Model\V1User
     */
    protected function transformResponseBody(\Psr\Http\Message\ResponseInterface $response, \Symfony\Component\Serializer\SerializerInterface $serializer, ?string $contentType = null)
    {
        $status = $response->getStatusCode();
        $body = (string) $response->getBody();
        if (is_null($contentType) === false && (200 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            return $serializer->deserialize($body, 'Hearth\Generated\Admin\Model\V1User', 'json');
        }
        if (is_null($contentType) === false && (400 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            throw new \Hearth\Generated\Admin\Exception\AdminPatchUserRequiredActionsBadRequestException($serializer->deserialize($body, 'Hearth\Generated\Admin\Model\RpcStatus', 'json'), $response);
        }
        if (is_null($contentType) === false && (401 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            throw new \Hearth\Generated\Admin\Exception\AdminPatchUserRequiredActionsUnauthorizedException($serializer->deserialize($body, 'Hearth\Generated\Admin\Model\RpcStatus', 'json'), $response);
        }
    }
    public function getAuthenticationScopes(): array
    {
        return ['bearerAuth', 'realmId'];
    }
}