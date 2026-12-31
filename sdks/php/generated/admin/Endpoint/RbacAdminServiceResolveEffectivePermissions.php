<?php

namespace Hearth\Generated\Admin\Endpoint;

class RbacAdminServiceResolveEffectivePermissions extends \Hearth\Generated\Admin\Runtime\Client\BaseEndpoint implements \Hearth\Generated\Admin\Runtime\Client\Endpoint
{
    protected $user_id;
    /**
     * @param string $userId
     * @param array{
     *    "realm_id"?: string,
     *    "org_id"?: string, //optional; empty means realm-only
     *    "scope"?: string, //optional; empty means no narrowing. A scope that does not exist, or a request of which none can be granted, is refused with 400 `invalid_scope`
     * } $queryParameters
     */
    public function __construct(string $userId, array $queryParameters = [])
    {
        $this->user_id = $userId;
        $this->queryParameters = $queryParameters;
    }
    use \Hearth\Generated\Admin\Runtime\Client\EndpointTrait;
    public function getMethod(): string
    {
        return 'GET';
    }
    public function getUri(): string
    {
        return str_replace(['{user_id}'], [rawurlencode($this->user_id)], '/admin/users/{user_id}/effective-permissions');
    }
    public function getBody(\Symfony\Component\Serializer\SerializerInterface $serializer, $streamFactory = null): array
    {
        return [[], null];
    }
    public function getExtraHeaders(): array
    {
        return ['Accept' => ['application/json']];
    }
    protected function getQueryOptionsResolver(): \Symfony\Component\OptionsResolver\OptionsResolver
    {
        $optionsResolver = parent::getQueryOptionsResolver();
        $optionsResolver->setDefined(['realm_id', 'org_id', 'scope']);
        $optionsResolver->setRequired([]);
        $optionsResolver->setDefaults([]);
        $optionsResolver->addAllowedTypes('realm_id', ['string']);
        $optionsResolver->addAllowedTypes('org_id', ['string']);
        $optionsResolver->addAllowedTypes('scope', ['string']);
        return $optionsResolver;
    }
    /**
     * {@inheritdoc}
     *
     * @throws \Hearth\Generated\Admin\Exception\RbacAdminServiceResolveEffectivePermissionsUnauthorizedException
     *
     * @return null|\Hearth\Generated\Admin\Model\V1ResolveEffectivePermissionsResponse|\Hearth\Generated\Admin\Model\RpcStatus
     */
    protected function transformResponseBody(\Psr\Http\Message\ResponseInterface $response, \Symfony\Component\Serializer\SerializerInterface $serializer, ?string $contentType = null)
    {
        $status = $response->getStatusCode();
        $body = (string) $response->getBody();
        if (is_null($contentType) === false && (200 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            return $serializer->deserialize($body, 'Hearth\Generated\Admin\Model\V1ResolveEffectivePermissionsResponse', 'json');
        }
        if (is_null($contentType) === false && (401 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            throw new \Hearth\Generated\Admin\Exception\RbacAdminServiceResolveEffectivePermissionsUnauthorizedException($serializer->deserialize($body, 'Hearth\Generated\Admin\Model\RpcStatus', 'json'), $response);
        }
        if (stripos(strtolower($contentType), 'application/json') !== false) {
            return $serializer->deserialize($body, 'Hearth\Generated\Admin\Model\RpcStatus', 'json');
        }
    }
    public function getAuthenticationScopes(): array
    {
        return ['bearerAuth', 'realmId'];
    }
}