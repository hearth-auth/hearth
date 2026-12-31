<?php

namespace Hearth\Generated\Admin\Endpoint;

class AdminClusterAddMember extends \Hearth\Generated\Admin\Runtime\Client\BaseEndpoint implements \Hearth\Generated\Admin\Runtime\Client\Endpoint
{
    /**
     * Adds the node as a learner. Answers once the entry that adds it commits; the learner then catches up. Start the node with `cluster.join_existing: true` first. An add of a member at the same address answers the same.
     * @param null|\Hearth\Generated\Admin\Model\AdminClusterAddMemberRequest $requestBody
     */
    public function __construct(?\Hearth\Generated\Admin\Model\AdminClusterAddMemberRequest $requestBody = null)
    {
        $this->body = $requestBody;
    }
    use \Hearth\Generated\Admin\Runtime\Client\EndpointTrait;
    public function getMethod(): string
    {
        return 'POST';
    }
    public function getUri(): string
    {
        return '/admin/cluster/members';
    }
    public function getBody(\Symfony\Component\Serializer\SerializerInterface $serializer, $streamFactory = null): array
    {
        if ($this->body instanceof \Hearth\Generated\Admin\Model\AdminClusterAddMemberRequest) {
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
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterAddMemberBadRequestException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterAddMemberForbiddenException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterAddMemberRequestEntityTooLargeException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterAddMemberConflictException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterAddMemberServiceUnavailableException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterAddMemberUnauthorizedException
     *
     * @return null|\Hearth\Generated\Admin\Model\AdminClusterMember
     */
    protected function transformResponseBody(\Psr\Http\Message\ResponseInterface $response, \Symfony\Component\Serializer\SerializerInterface $serializer, ?string $contentType = null)
    {
        $status = $response->getStatusCode();
        $body = (string) $response->getBody();
        if (is_null($contentType) === false && (202 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            return $serializer->deserialize($body, 'Hearth\Generated\Admin\Model\AdminClusterMember', 'json');
        }
        if (is_null($contentType) === false && (400 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            throw new \Hearth\Generated\Admin\Exception\AdminClusterAddMemberBadRequestException($serializer->deserialize($body, 'Hearth\Generated\Admin\Model\AdminClusterError', 'json'), $response);
        }
        if (is_null($contentType) === false && (403 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            throw new \Hearth\Generated\Admin\Exception\AdminClusterAddMemberForbiddenException($serializer->deserialize($body, 'Hearth\Generated\Admin\Model\AdminClusterError', 'json'), $response);
        }
        if (is_null($contentType) === false && (413 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            throw new \Hearth\Generated\Admin\Exception\AdminClusterAddMemberRequestEntityTooLargeException($serializer->deserialize($body, 'Hearth\Generated\Admin\Model\AdminClusterError', 'json'), $response);
        }
        if (is_null($contentType) === false && (409 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            throw new \Hearth\Generated\Admin\Exception\AdminClusterAddMemberConflictException($serializer->deserialize($body, 'Hearth\Generated\Admin\Model\AdminClusterError', 'json'), $response);
        }
        if (is_null($contentType) === false && (503 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            throw new \Hearth\Generated\Admin\Exception\AdminClusterAddMemberServiceUnavailableException($serializer->deserialize($body, 'Hearth\Generated\Admin\Model\AdminClusterError', 'json'), $response);
        }
        if (is_null($contentType) === false && (401 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            throw new \Hearth\Generated\Admin\Exception\AdminClusterAddMemberUnauthorizedException($serializer->deserialize($body, 'Hearth\Generated\Admin\Model\RpcStatus', 'json'), $response);
        }
    }
    public function getAuthenticationScopes(): array
    {
        return ['bearerAuth', 'realmId'];
    }
}