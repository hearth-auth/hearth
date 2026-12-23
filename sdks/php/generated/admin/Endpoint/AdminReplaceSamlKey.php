<?php

namespace Hearth\Generated\Admin\Endpoint;

class AdminReplaceSamlKey extends \Hearth\Generated\Admin\Runtime\Client\BaseEndpoint implements \Hearth\Generated\Admin\Runtime\Client\Endpoint
{
    protected $id;
    /**
     * `publish` makes a new key and publishes its certificate in the SP metadata next to the old one, which goes on signing. `switch` signs with the new key and removes the old one. `now` does both at once, for a stolen key. The private key is never returned. Caller must be a system-realm admin, with `X-Realm-ID` set to the system realm.
     * @param string $id
     * @param array{
     *    "step": string,
     * } $queryParameters
     */
    public function __construct(string $id, array $queryParameters = [])
    {
        $this->id = $id;
        $this->queryParameters = $queryParameters;
    }
    use \Hearth\Generated\Admin\Runtime\Client\EndpointTrait;
    public function getMethod(): string
    {
        return 'POST';
    }
    public function getUri(): string
    {
        return str_replace(['{id}'], [rawurlencode($this->id)], '/admin/realms/{id}/replace-saml-key');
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
        $optionsResolver->setDefined(['step']);
        $optionsResolver->setRequired(['step']);
        $optionsResolver->setDefaults([]);
        $optionsResolver->addAllowedTypes('step', ['string']);
        return $optionsResolver;
    }
    /**
     * {@inheritdoc}
     *
     * @throws \Hearth\Generated\Admin\Exception\AdminReplaceSamlKeyBadRequestException
     * @throws \Hearth\Generated\Admin\Exception\AdminReplaceSamlKeyForbiddenException
     * @throws \Hearth\Generated\Admin\Exception\AdminReplaceSamlKeyConflictException
     *
     * @return null|\Hearth\Generated\Admin\Model\AdminRealmsIdReplaceSamlKeyPostResponse200
     */
    protected function transformResponseBody(\Psr\Http\Message\ResponseInterface $response, \Symfony\Component\Serializer\SerializerInterface $serializer, ?string $contentType = null)
    {
        $status = $response->getStatusCode();
        $body = (string) $response->getBody();
        if (is_null($contentType) === false && (200 === $status && stripos(strtolower($contentType), 'application/json') !== false)) {
            return $serializer->deserialize($body, 'Hearth\Generated\Admin\Model\AdminRealmsIdReplaceSamlKeyPostResponse200', 'json');
        }
        if (400 === $status) {
            throw new \Hearth\Generated\Admin\Exception\AdminReplaceSamlKeyBadRequestException($response);
        }
        if (403 === $status) {
            throw new \Hearth\Generated\Admin\Exception\AdminReplaceSamlKeyForbiddenException($response);
        }
        if (409 === $status) {
            throw new \Hearth\Generated\Admin\Exception\AdminReplaceSamlKeyConflictException($response);
        }
    }
    public function getAuthenticationScopes(): array
    {
        return [];
    }
}