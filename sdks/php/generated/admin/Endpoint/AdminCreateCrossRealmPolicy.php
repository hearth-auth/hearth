<?php

namespace Hearth\Generated\Admin\Endpoint;

class AdminCreateCrossRealmPolicy extends \Hearth\Generated\Admin\Runtime\Client\BaseEndpoint implements \Hearth\Generated\Admin\Runtime\Client\Endpoint
{
    protected $realm_id;
    /**
     * Limits what the operators of the server may do in the realm. When the realm has a policy, an operator needs a token from `hearth admin token`.
     * @param string $realmId
     * @param null|\Hearth\Generated\Admin\Model\CreateCrossRealmPolicyRequest $requestBody
     */
    public function __construct(string $realmId, ?\Hearth\Generated\Admin\Model\CreateCrossRealmPolicyRequest $requestBody = null)
    {
        $this->realm_id = $realmId;
        $this->body = $requestBody;
    }
    use \Hearth\Generated\Admin\Runtime\Client\EndpointTrait;
    public function getMethod(): string
    {
        return 'POST';
    }
    public function getUri(): string
    {
        return str_replace(['{realm_id}'], [rawurlencode($this->realm_id)], '/admin/realms/{realm_id}/cross-realm-policies');
    }
    public function getBody(\Symfony\Component\Serializer\SerializerInterface $serializer, $streamFactory = null): array
    {
        if ($this->body instanceof \Hearth\Generated\Admin\Model\CreateCrossRealmPolicyRequest) {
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
     * @throws \Hearth\Generated\Admin\Exception\AdminCreateCrossRealmPolicyBadRequestException
     * @throws \Hearth\Generated\Admin\Exception\AdminCreateCrossRealmPolicyForbiddenException
     * @throws \Hearth\Generated\Admin\Exception\AdminCreateCrossRealmPolicyUnauthorizedException
     *
     * @return null|\Hearth\Generated\Admin\Model\CrossRealmPolicy
     */
    protected function transformResponseBody(\Psr\Http\Message\ResponseInterface $response, \Symfony\Component\Serializer\SerializerInterface $serializer, ?string $contentType = null)
    {
        $status = $response->getStatusCode();
        $body = (string) $response->getBody();
        if (is_null($contentType) === false && (201 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            return $serializer->deserialize($body, 'Hearth\Generated\Admin\Model\CrossRealmPolicy', 'json');
        }
        if (is_null($contentType) === false && (400 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            throw new \Hearth\Generated\Admin\Exception\AdminCreateCrossRealmPolicyBadRequestException($serializer->deserialize($body, 'Hearth\Generated\Admin\Model\RpcStatus', 'json'), $response);
        }
        if (is_null($contentType) === false && (403 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            throw new \Hearth\Generated\Admin\Exception\AdminCreateCrossRealmPolicyForbiddenException($serializer->deserialize($body, 'Hearth\Generated\Admin\Model\RpcStatus', 'json'), $response);
        }
        if (is_null($contentType) === false && (401 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            throw new \Hearth\Generated\Admin\Exception\AdminCreateCrossRealmPolicyUnauthorizedException($serializer->deserialize($body, 'Hearth\Generated\Admin\Model\RpcStatus', 'json'), $response);
        }
    }
    public function getAuthenticationScopes(): array
    {
        return ['bearerAuth', 'realmId'];
    }
}