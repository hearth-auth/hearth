<?php

namespace Hearth\Generated\Admin\Endpoint;

class AdminClusterReplaceMember extends \Hearth\Generated\Admin\Runtime\Client\BaseEndpoint implements \Hearth\Generated\Admin\Runtime\Client\Endpoint
{
    protected $node_id;
    /**
     * Replaces the voter `node_id` by the caught-up learner `new_node_id` in one joint change and retires `node_id`. Answers once the new voter set commits. Once `node_id` is retired and gone and `new_node_id` is a voter, answers the same.
     * @param int $nodeId
     * @param null|\Hearth\Generated\Admin\Model\AdminClusterReplaceMemberRequest $requestBody
     */
    public function __construct(int $nodeId, ?\Hearth\Generated\Admin\Model\AdminClusterReplaceMemberRequest $requestBody = null)
    {
        $this->node_id = $nodeId;
        $this->body = $requestBody;
    }
    use \Hearth\Generated\Admin\Runtime\Client\EndpointTrait;
    public function getMethod(): string
    {
        return 'POST';
    }
    public function getUri(): string
    {
        return str_replace(['{node_id}'], [rawurlencode($this->node_id)], '/admin/cluster/members/{node_id}/replace');
    }
    public function getBody(\Symfony\Component\Serializer\SerializerInterface $serializer, $streamFactory = null): array
    {
        if ($this->body instanceof \Hearth\Generated\Admin\Model\AdminClusterReplaceMemberRequest) {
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
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterReplaceMemberBadRequestException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterReplaceMemberForbiddenException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterReplaceMemberRequestEntityTooLargeException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterReplaceMemberConflictException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterReplaceMemberServiceUnavailableException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterReplaceMemberUnauthorizedException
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
            throw new \Hearth\Generated\Admin\Exception\AdminClusterReplaceMemberBadRequestException($serializer->deserialize($body, 'Hearth\Generated\Admin\Model\AdminClusterError', 'json'), $response);
        }
        if (is_null($contentType) === false && (403 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            throw new \Hearth\Generated\Admin\Exception\AdminClusterReplaceMemberForbiddenException($serializer->deserialize($body, 'Hearth\Generated\Admin\Model\AdminClusterError', 'json'), $response);
        }
        if (is_null($contentType) === false && (413 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            throw new \Hearth\Generated\Admin\Exception\AdminClusterReplaceMemberRequestEntityTooLargeException($serializer->deserialize($body, 'Hearth\Generated\Admin\Model\AdminClusterError', 'json'), $response);
        }
        if (is_null($contentType) === false && (409 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            throw new \Hearth\Generated\Admin\Exception\AdminClusterReplaceMemberConflictException($serializer->deserialize($body, 'Hearth\Generated\Admin\Model\AdminClusterError', 'json'), $response);
        }
        if (is_null($contentType) === false && (503 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            throw new \Hearth\Generated\Admin\Exception\AdminClusterReplaceMemberServiceUnavailableException($serializer->deserialize($body, 'Hearth\Generated\Admin\Model\AdminClusterError', 'json'), $response);
        }
        if (is_null($contentType) === false && (401 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            throw new \Hearth\Generated\Admin\Exception\AdminClusterReplaceMemberUnauthorizedException($serializer->deserialize($body, 'Hearth\Generated\Admin\Model\RpcStatus', 'json'), $response);
        }
    }
    public function getAuthenticationScopes(): array
    {
        return ['bearerAuth', 'realmId'];
    }
}