<?php

namespace Hearth\Generated\Admin\Endpoint;

class AdminDeleteCrossRealmPolicy extends \Hearth\Generated\Admin\Runtime\Client\BaseEndpoint implements \Hearth\Generated\Admin\Runtime\Client\Endpoint
{
    protected $realm_id;
    protected $policy_id;
    /**
     * An operator needs a token from `hearth admin token`, made on the stopped server.
     * @param string $realmId
     * @param string $policyId
     */
    public function __construct(string $realmId, string $policyId)
    {
        $this->realm_id = $realmId;
        $this->policy_id = $policyId;
    }
    use \Hearth\Generated\Admin\Runtime\Client\EndpointTrait;
    public function getMethod(): string
    {
        return 'DELETE';
    }
    public function getUri(): string
    {
        return str_replace(['{realm_id}', '{policy_id}'], [rawurlencode($this->realm_id), rawurlencode($this->policy_id)], '/admin/realms/{realm_id}/cross-realm-policies/{policy_id}');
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
     * @throws \Hearth\Generated\Admin\Exception\AdminDeleteCrossRealmPolicyForbiddenException
     * @throws \Hearth\Generated\Admin\Exception\AdminDeleteCrossRealmPolicyNotFoundException
     * @throws \Hearth\Generated\Admin\Exception\AdminDeleteCrossRealmPolicyUnauthorizedException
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
        if (is_null($contentType) === false && (403 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            throw new \Hearth\Generated\Admin\Exception\AdminDeleteCrossRealmPolicyForbiddenException($serializer->deserialize($body, 'Hearth\Generated\Admin\Model\RpcStatus', 'json'), $response);
        }
        if (is_null($contentType) === false && (404 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            throw new \Hearth\Generated\Admin\Exception\AdminDeleteCrossRealmPolicyNotFoundException($serializer->deserialize($body, 'Hearth\Generated\Admin\Model\RpcStatus', 'json'), $response);
        }
        if (is_null($contentType) === false && (401 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            throw new \Hearth\Generated\Admin\Exception\AdminDeleteCrossRealmPolicyUnauthorizedException($serializer->deserialize($body, 'Hearth\Generated\Admin\Model\RpcStatus', 'json'), $response);
        }
    }
    public function getAuthenticationScopes(): array
    {
        return ['bearerAuth', 'realmId'];
    }
}