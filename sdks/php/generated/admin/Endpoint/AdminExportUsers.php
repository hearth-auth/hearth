<?php

namespace Hearth\Generated\Admin\Endpoint;

class AdminExportUsers extends \Hearth\Generated\Admin\Runtime\Client\BaseEndpoint implements \Hearth\Generated\Admin\Runtime\Client\Endpoint
{
    /**
     * @param array{
     *    "format"?: string, //`ndjson` for one user per line. Any other value is refused
     *    "email"?: string, //Exact email match
     *    "username"?: string, //Part of the display name
     *    "status"?: string,
     *    "attr"?: string, //An attribute as `key:value`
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
        return '/admin/users/export';
    }
    public function getBody(\Symfony\Component\Serializer\SerializerInterface $serializer, $streamFactory = null): array
    {
        return [[], null];
    }
    protected function getQueryOptionsResolver(): \Symfony\Component\OptionsResolver\OptionsResolver
    {
        $optionsResolver = parent::getQueryOptionsResolver();
        $optionsResolver->setDefined(['format', 'email', 'username', 'status', 'attr']);
        $optionsResolver->setRequired([]);
        $optionsResolver->setDefaults(['format' => 'json']);
        $optionsResolver->addAllowedTypes('format', ['string']);
        $optionsResolver->addAllowedTypes('email', ['string']);
        $optionsResolver->addAllowedTypes('username', ['string']);
        $optionsResolver->addAllowedTypes('status', ['string']);
        $optionsResolver->addAllowedTypes('attr', ['string']);
        return $optionsResolver;
    }
    /**
     * {@inheritdoc}
     *
     * @throws \Hearth\Generated\Admin\Exception\AdminExportUsersBadRequestException
     * @throws \Hearth\Generated\Admin\Exception\AdminExportUsersForbiddenException
     * @throws \Hearth\Generated\Admin\Exception\AdminExportUsersTooManyRequestsException
     *
     * @return null
     */
    protected function transformResponseBody(\Psr\Http\Message\ResponseInterface $response, \Symfony\Component\Serializer\SerializerInterface $serializer, ?string $contentType = null)
    {
        $status = $response->getStatusCode();
        $body = (string) $response->getBody();
        if (200 === $status) {
            return null;
        }
        if (400 === $status) {
            throw new \Hearth\Generated\Admin\Exception\AdminExportUsersBadRequestException($response);
        }
        if (403 === $status) {
            throw new \Hearth\Generated\Admin\Exception\AdminExportUsersForbiddenException($response);
        }
        if (429 === $status) {
            throw new \Hearth\Generated\Admin\Exception\AdminExportUsersTooManyRequestsException($response);
        }
    }
    public function getAuthenticationScopes(): array
    {
        return [];
    }
}