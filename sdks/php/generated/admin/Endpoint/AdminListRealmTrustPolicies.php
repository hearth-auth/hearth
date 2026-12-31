<?php

namespace Hearth\Generated\Admin\Endpoint;

class AdminListRealmTrustPolicies extends \Hearth\Generated\Admin\Runtime\Client\BaseEndpoint implements \Hearth\Generated\Admin\Runtime\Client\Endpoint
{
    protected $realm_id;
    /**
     * @param string $realmId
     */
    public function __construct(string $realmId)
    {
        $this->realm_id = $realmId;
    }
    use \Hearth\Generated\Admin\Runtime\Client\EndpointTrait;
    public function getMethod(): string
    {
        return 'GET';
    }
    public function getUri(): string
    {
        return str_replace(['{realm_id}'], [rawurlencode($this->realm_id)], '/admin/realms/{realm_id}/cross-realm-policies');
    }
    public function getBody(\Symfony\Component\Serializer\SerializerInterface $serializer, $streamFactory = null): array
    {
        return [[], null];
    }
    public function getExtraHeaders(): array
    {
        return ['Accept' => ['application/json']];
    }
    /**
     * {@inheritdoc}
     *
     * @throws \Hearth\Generated\Admin\Exception\AdminListRealmTrustPoliciesForbiddenException
     *
     * @return null|\Hearth\Generated\Admin\Model\AdminRealmsRealmIdCrossRealmPoliciesGetResponse200
     */
    protected function transformResponseBody(\Psr\Http\Message\ResponseInterface $response, \Symfony\Component\Serializer\SerializerInterface $serializer, ?string $contentType = null)
    {
        $status = $response->getStatusCode();
        $body = (string) $response->getBody();
        if (is_null($contentType) === false && (200 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            return $serializer->deserialize($body, 'Hearth\Generated\Admin\Model\AdminRealmsRealmIdCrossRealmPoliciesGetResponse200', 'json');
        }
        if (403 === $status) {
            throw new \Hearth\Generated\Admin\Exception\AdminListRealmTrustPoliciesForbiddenException($response);
        }
    }
    public function getAuthenticationScopes(): array
    {
        return [];
    }
}