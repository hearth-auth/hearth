<?php

namespace Hearth\Generated\Admin\Endpoint;

class AdminClusterRemoveMember extends \Hearth\Generated\Admin\Runtime\Client\BaseEndpoint implements \Hearth\Generated\Admin\Runtime\Client\Endpoint
{
    protected $node_id;
    /**
     * Removes the voter or learner and retires its node ID for the life of the cluster. Answers once the change commits. A retired ID answers the same. To remove the leader, step it down first.
     * @param int $nodeId
     */
    public function __construct(int $nodeId)
    {
        $this->node_id = $nodeId;
    }
    use \Hearth\Generated\Admin\Runtime\Client\EndpointTrait;
    public function getMethod(): string
    {
        return 'DELETE';
    }
    public function getUri(): string
    {
        return str_replace(['{node_id}'], [rawurlencode($this->node_id)], '/admin/cluster/members/{node_id}');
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
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterRemoveMemberBadRequestException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterRemoveMemberForbiddenException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterRemoveMemberConflictException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterRemoveMemberServiceUnavailableException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterRemoveMemberUnauthorizedException
     *
     * @return null|\Hearth\Generated\Admin\Model\AdminClusterMembers
     */
    protected function transformResponseBody(\Psr\Http\Message\ResponseInterface $response, \Symfony\Component\Serializer\SerializerInterface $serializer, ?string $contentType = null)
    {
        $status = $response->getStatusCode();
        $body = (string) $response->getBody();
        if (is_null($contentType) === false && (200 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            return $serializer->deserialize($body, 'Hearth\Generated\Admin\Model\AdminClusterMembers', 'json');
        }
        if (is_null($contentType) === false && (400 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            throw new \Hearth\Generated\Admin\Exception\AdminClusterRemoveMemberBadRequestException($serializer->deserialize($body, 'Hearth\Generated\Admin\Model\AdminClusterError', 'json'), $response);
        }
        if (is_null($contentType) === false && (403 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            throw new \Hearth\Generated\Admin\Exception\AdminClusterRemoveMemberForbiddenException($serializer->deserialize($body, 'Hearth\Generated\Admin\Model\AdminClusterError', 'json'), $response);
        }
        if (is_null($contentType) === false && (409 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            throw new \Hearth\Generated\Admin\Exception\AdminClusterRemoveMemberConflictException($serializer->deserialize($body, 'Hearth\Generated\Admin\Model\AdminClusterError', 'json'), $response);
        }
        if (is_null($contentType) === false && (503 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            throw new \Hearth\Generated\Admin\Exception\AdminClusterRemoveMemberServiceUnavailableException($serializer->deserialize($body, 'Hearth\Generated\Admin\Model\AdminClusterError', 'json'), $response);
        }
        if (is_null($contentType) === false && (401 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            throw new \Hearth\Generated\Admin\Exception\AdminClusterRemoveMemberUnauthorizedException($serializer->deserialize($body, 'Hearth\Generated\Admin\Model\RpcStatus', 'json'), $response);
        }
    }
    public function getAuthenticationScopes(): array
    {
        return ['bearerAuth', 'realmId'];
    }
}