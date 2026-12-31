<?php

namespace Hearth\Generated\Admin\Endpoint;

class AdminClusterPromoteMember extends \Hearth\Generated\Admin\Runtime\Client\BaseEndpoint implements \Hearth\Generated\Admin\Runtime\Client\Endpoint
{
    protected $node_id;
    /**
     * Makes the caught-up learner a voter. Answers once the new voter set commits. A voter answers the same.
     * @param int $nodeId
     */
    public function __construct(int $nodeId)
    {
        $this->node_id = $nodeId;
    }
    use \Hearth\Generated\Admin\Runtime\Client\EndpointTrait;
    public function getMethod(): string
    {
        return 'POST';
    }
    public function getUri(): string
    {
        return str_replace(['{node_id}'], [rawurlencode($this->node_id)], '/admin/cluster/members/{node_id}/promote');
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
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterPromoteMemberBadRequestException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterPromoteMemberForbiddenException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterPromoteMemberConflictException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterPromoteMemberServiceUnavailableException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterPromoteMemberUnauthorizedException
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
            throw new \Hearth\Generated\Admin\Exception\AdminClusterPromoteMemberBadRequestException($serializer->deserialize($body, 'Hearth\Generated\Admin\Model\AdminClusterError', 'json'), $response);
        }
        if (is_null($contentType) === false && (403 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            throw new \Hearth\Generated\Admin\Exception\AdminClusterPromoteMemberForbiddenException($serializer->deserialize($body, 'Hearth\Generated\Admin\Model\AdminClusterError', 'json'), $response);
        }
        if (is_null($contentType) === false && (409 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            throw new \Hearth\Generated\Admin\Exception\AdminClusterPromoteMemberConflictException($serializer->deserialize($body, 'Hearth\Generated\Admin\Model\AdminClusterError', 'json'), $response);
        }
        if (is_null($contentType) === false && (503 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            throw new \Hearth\Generated\Admin\Exception\AdminClusterPromoteMemberServiceUnavailableException($serializer->deserialize($body, 'Hearth\Generated\Admin\Model\AdminClusterError', 'json'), $response);
        }
        if (is_null($contentType) === false && (401 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            throw new \Hearth\Generated\Admin\Exception\AdminClusterPromoteMemberUnauthorizedException($serializer->deserialize($body, 'Hearth\Generated\Admin\Model\RpcStatus', 'json'), $response);
        }
    }
    public function getAuthenticationScopes(): array
    {
        return ['bearerAuth', 'realmId'];
    }
}