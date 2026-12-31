<?php

namespace Hearth\Generated\Admin\Endpoint;

class AdminCreateRealmTrustPolicy extends \Hearth\Generated\Admin\Runtime\Client\BaseEndpoint implements \Hearth\Generated\Admin\Runtime\Client\Endpoint
{
    protected $realm_id;
    /**
     * Limits what the operators of the server may do in the realm. When the realm has a policy, an operator needs a token from `hearth admin token`.
     * @param string $realmId
     * @param null|\Hearth\Generated\Admin\Model\AdminRealmsRealmIdCrossRealmPoliciesPostBody $requestBody
     */
    public function __construct(string $realmId, ?\Hearth\Generated\Admin\Model\AdminRealmsRealmIdCrossRealmPoliciesPostBody $requestBody = null)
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
        if ($this->body instanceof \Hearth\Generated\Admin\Model\AdminRealmsRealmIdCrossRealmPoliciesPostBody) {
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
     * @throws \Hearth\Generated\Admin\Exception\AdminCreateRealmTrustPolicyBadRequestException
     * @throws \Hearth\Generated\Admin\Exception\AdminCreateRealmTrustPolicyForbiddenException
     *
     * @return null|\Hearth\Generated\Admin\Model\CrossRealmTrustPolicy
     */
    protected function transformResponseBody(\Psr\Http\Message\ResponseInterface $response, \Symfony\Component\Serializer\SerializerInterface $serializer, ?string $contentType = null)
    {
        $status = $response->getStatusCode();
        $body = (string) $response->getBody();
        if (is_null($contentType) === false && (201 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            return $serializer->deserialize($body, 'Hearth\Generated\Admin\Model\CrossRealmTrustPolicy', 'json');
        }
        if (400 === $status) {
            throw new \Hearth\Generated\Admin\Exception\AdminCreateRealmTrustPolicyBadRequestException($response);
        }
        if (403 === $status) {
            throw new \Hearth\Generated\Admin\Exception\AdminCreateRealmTrustPolicyForbiddenException($response);
        }
    }
    public function getAuthenticationScopes(): array
    {
        return [];
    }
}