<?php

namespace Hearth\Generated\Admin\Endpoint;

class AdminListAuditEvents extends \Hearth\Generated\Admin\Runtime\Client\BaseEndpoint implements \Hearth\Generated\Admin\Runtime\Client\Endpoint
{
    /**
     * Requires `hearth.realm.admin`. Newest first.
     * @param array{
     *    "actor"?: string,
     *    "action"?: string, //An audit action name, e.g. `UserCreated`.
     *    "start_time"?: int, //Microseconds since the Unix epoch.
     *    "end_time"?: int, //Microseconds since the Unix epoch.
     *    "limit"?: int, //Default 50, at most 200.
     *    "agent_id"?: string, //The ID of an agent. Finds the events that name this agent as the actor, as the changed record, or anywhere in a delegation chain.
     *    "tool"?: string, //The exact name of a tool.
     * } $queryParameters
     */
    public function __construct(array $queryParameters = [])
    {
        $this->queryParameters = $queryParameters;
    }
    use \Hearth\Generated\Admin\Runtime\Client\EndpointTrait;
    public function getMethod(): string
    {
        return 'GET';
    }
    public function getUri(): string
    {
        return '/admin/audit';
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
        $optionsResolver->setDefined(['actor', 'action', 'start_time', 'end_time', 'limit', 'agent_id', 'tool']);
        $optionsResolver->setRequired([]);
        $optionsResolver->setDefaults([]);
        $optionsResolver->addAllowedTypes('actor', ['string']);
        $optionsResolver->addAllowedTypes('action', ['string']);
        $optionsResolver->addAllowedTypes('start_time', ['int']);
        $optionsResolver->addAllowedTypes('end_time', ['int']);
        $optionsResolver->addAllowedTypes('limit', ['int']);
        $optionsResolver->addAllowedTypes('agent_id', ['string']);
        $optionsResolver->addAllowedTypes('tool', ['string']);
        return $optionsResolver;
    }
    /**
     * {@inheritdoc}
     *
     * @throws \Hearth\Generated\Admin\Exception\AdminListAuditEventsBadRequestException
     * @throws \Hearth\Generated\Admin\Exception\AdminListAuditEventsUnauthorizedException
     *
     * @return null|\Hearth\Generated\Admin\Model\AdminAuditEventList
     */
    protected function transformResponseBody(\Psr\Http\Message\ResponseInterface $response, \Symfony\Component\Serializer\SerializerInterface $serializer, ?string $contentType = null)
    {
        $status = $response->getStatusCode();
        $body = (string) $response->getBody();
        if (is_null($contentType) === false && (200 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            return $serializer->deserialize($body, 'Hearth\Generated\Admin\Model\AdminAuditEventList', 'json');
        }
        if (is_null($contentType) === false && (400 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            throw new \Hearth\Generated\Admin\Exception\AdminListAuditEventsBadRequestException($serializer->deserialize($body, 'Hearth\Generated\Admin\Model\RpcStatus', 'json'), $response);
        }
        if (is_null($contentType) === false && (401 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            throw new \Hearth\Generated\Admin\Exception\AdminListAuditEventsUnauthorizedException($serializer->deserialize($body, 'Hearth\Generated\Admin\Model\RpcStatus', 'json'), $response);
        }
    }
    public function getAuthenticationScopes(): array
    {
        return ['bearerAuth', 'realmId'];
    }
}