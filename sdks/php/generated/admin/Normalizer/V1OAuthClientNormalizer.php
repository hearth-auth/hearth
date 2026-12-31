<?php

namespace Hearth\Generated\Admin\Normalizer;

use Jane\Component\JsonSchemaRuntime\Reference;
use Hearth\Generated\Admin\Runtime\Normalizer\CheckArray;
use Hearth\Generated\Admin\Runtime\Normalizer\ValidatorTrait;
use Symfony\Component\Serializer\Normalizer\DenormalizerAwareInterface;
use Symfony\Component\Serializer\Normalizer\DenormalizerAwareTrait;
use Symfony\Component\Serializer\Normalizer\DenormalizerInterface;
use Symfony\Component\Serializer\Normalizer\NormalizerAwareInterface;
use Symfony\Component\Serializer\Normalizer\NormalizerAwareTrait;
use Symfony\Component\Serializer\Normalizer\NormalizerInterface;
class V1OAuthClientNormalizer implements DenormalizerInterface, NormalizerInterface, DenormalizerAwareInterface, NormalizerAwareInterface
{
    use DenormalizerAwareTrait;
    use NormalizerAwareTrait;
    use CheckArray;
    use ValidatorTrait;
    public function supportsDenormalization(mixed $data, string $type, ?string $format = null, array $context = []): bool
    {
        return $type === \Hearth\Generated\Admin\Model\V1OAuthClient::class;
    }
    public function supportsNormalization(mixed $data, ?string $format = null, array $context = []): bool
    {
        return is_object($data) && get_class($data) === \Hearth\Generated\Admin\Model\V1OAuthClient::class;
    }
    public function denormalize(mixed $data, string $type, ?string $format = null, array $context = []): mixed
    {
        $object = new \Hearth\Generated\Admin\Model\V1OAuthClient();
        if (null === $data || false === \is_array($data)) {
            return $object;
        }
        if (isset($data['$ref']) && !isset($data['type']) && !isset($data['properties']) && !isset($data['allOf'])) {
            return new Reference($data['$ref'], $context['document-origin']);
        }
        if (isset($data['$recursiveRef'])) {
            return new Reference($data['$recursiveRef'], $context['document-origin']);
        }
        if (\array_key_exists('is_confidential', $data) && \is_int($data['is_confidential'])) {
            $data['is_confidential'] = (bool) $data['is_confidential'];
        }
        if (\array_key_exists('dpop_bound_access_tokens', $data) && \is_int($data['dpop_bound_access_tokens'])) {
            $data['dpop_bound_access_tokens'] = (bool) $data['dpop_bound_access_tokens'];
        }
        if (\array_key_exists('require_pkce', $data) && \is_int($data['require_pkce'])) {
            $data['require_pkce'] = (bool) $data['require_pkce'];
        }
        if (\array_key_exists('require_consent', $data) && \is_int($data['require_consent'])) {
            $data['require_consent'] = (bool) $data['require_consent'];
        }
        if (\array_key_exists('client_id', $data) && $data['client_id'] !== null) {
            $object->setClientId($data['client_id']);
            unset($data['client_id']);
        }
        elseif (\array_key_exists('client_id', $data) && $data['client_id'] === null) {
            $object->setClientId(null);
            unset($data['client_id']);
        }
        if (\array_key_exists('client_name', $data) && $data['client_name'] !== null) {
            $object->setClientName($data['client_name']);
            unset($data['client_name']);
        }
        elseif (\array_key_exists('client_name', $data) && $data['client_name'] === null) {
            $object->setClientName(null);
            unset($data['client_name']);
        }
        if (\array_key_exists('redirect_uris', $data) && $data['redirect_uris'] !== null) {
            $values = [];
            foreach ($data['redirect_uris'] as $value) {
                $values[] = $value;
            }
            $object->setRedirectUris($values);
            unset($data['redirect_uris']);
        }
        elseif (\array_key_exists('redirect_uris', $data) && $data['redirect_uris'] === null) {
            $object->setRedirectUris(null);
            unset($data['redirect_uris']);
        }
        if (\array_key_exists('created_at', $data) && $data['created_at'] !== null) {
            $object->setCreatedAt($data['created_at']);
            unset($data['created_at']);
        }
        elseif (\array_key_exists('created_at', $data) && $data['created_at'] === null) {
            $object->setCreatedAt(null);
            unset($data['created_at']);
        }
        if (\array_key_exists('is_confidential', $data) && $data['is_confidential'] !== null) {
            $object->setIsConfidential($data['is_confidential']);
            unset($data['is_confidential']);
        }
        elseif (\array_key_exists('is_confidential', $data) && $data['is_confidential'] === null) {
            $object->setIsConfidential(null);
            unset($data['is_confidential']);
        }
        if (\array_key_exists('grant_types', $data) && $data['grant_types'] !== null) {
            $values_1 = [];
            foreach ($data['grant_types'] as $value_1) {
                $values_1[] = $value_1;
            }
            $object->setGrantTypes($values_1);
            unset($data['grant_types']);
        }
        elseif (\array_key_exists('grant_types', $data) && $data['grant_types'] === null) {
            $object->setGrantTypes(null);
            unset($data['grant_types']);
        }
        if (\array_key_exists('access_token_authorization', $data) && $data['access_token_authorization'] !== null) {
            $object->setAccessTokenAuthorization($data['access_token_authorization']);
            unset($data['access_token_authorization']);
        }
        elseif (\array_key_exists('access_token_authorization', $data) && $data['access_token_authorization'] === null) {
            $object->setAccessTokenAuthorization(null);
            unset($data['access_token_authorization']);
        }
        if (\array_key_exists('id_token_signed_response_alg', $data) && $data['id_token_signed_response_alg'] !== null) {
            $object->setIdTokenSignedResponseAlg($data['id_token_signed_response_alg']);
            unset($data['id_token_signed_response_alg']);
        }
        elseif (\array_key_exists('id_token_signed_response_alg', $data) && $data['id_token_signed_response_alg'] === null) {
            $object->setIdTokenSignedResponseAlg(null);
            unset($data['id_token_signed_response_alg']);
        }
        if (\array_key_exists('client_secret', $data) && $data['client_secret'] !== null) {
            $object->setClientSecret($data['client_secret']);
            unset($data['client_secret']);
        }
        elseif (\array_key_exists('client_secret', $data) && $data['client_secret'] === null) {
            $object->setClientSecret(null);
            unset($data['client_secret']);
        }
        if (\array_key_exists('dpop_bound_access_tokens', $data) && $data['dpop_bound_access_tokens'] !== null) {
            $object->setDpopBoundAccessTokens($data['dpop_bound_access_tokens']);
            unset($data['dpop_bound_access_tokens']);
        }
        elseif (\array_key_exists('dpop_bound_access_tokens', $data) && $data['dpop_bound_access_tokens'] === null) {
            $object->setDpopBoundAccessTokens(null);
            unset($data['dpop_bound_access_tokens']);
        }
        if (\array_key_exists('require_pkce', $data) && $data['require_pkce'] !== null) {
            $object->setRequirePkce($data['require_pkce']);
            unset($data['require_pkce']);
        }
        elseif (\array_key_exists('require_pkce', $data) && $data['require_pkce'] === null) {
            $object->setRequirePkce(null);
            unset($data['require_pkce']);
        }
        if (\array_key_exists('trust_level', $data) && $data['trust_level'] !== null) {
            $object->setTrustLevel($data['trust_level']);
            unset($data['trust_level']);
        }
        elseif (\array_key_exists('trust_level', $data) && $data['trust_level'] === null) {
            $object->setTrustLevel(null);
            unset($data['trust_level']);
        }
        if (\array_key_exists('require_consent', $data) && $data['require_consent'] !== null) {
            $object->setRequireConsent($data['require_consent']);
            unset($data['require_consent']);
        }
        elseif (\array_key_exists('require_consent', $data) && $data['require_consent'] === null) {
            $object->setRequireConsent(null);
            unset($data['require_consent']);
        }
        if (\array_key_exists('backchannel_logout_uri', $data) && $data['backchannel_logout_uri'] !== null) {
            $object->setBackchannelLogoutUri($data['backchannel_logout_uri']);
            unset($data['backchannel_logout_uri']);
        }
        elseif (\array_key_exists('backchannel_logout_uri', $data) && $data['backchannel_logout_uri'] === null) {
            $object->setBackchannelLogoutUri(null);
            unset($data['backchannel_logout_uri']);
        }
        if (\array_key_exists('frontchannel_logout_uri', $data) && $data['frontchannel_logout_uri'] !== null) {
            $object->setFrontchannelLogoutUri($data['frontchannel_logout_uri']);
            unset($data['frontchannel_logout_uri']);
        }
        elseif (\array_key_exists('frontchannel_logout_uri', $data) && $data['frontchannel_logout_uri'] === null) {
            $object->setFrontchannelLogoutUri(null);
            unset($data['frontchannel_logout_uri']);
        }
        if (\array_key_exists('post_logout_redirect_uris', $data) && $data['post_logout_redirect_uris'] !== null) {
            $values_2 = [];
            foreach ($data['post_logout_redirect_uris'] as $value_2) {
                $values_2[] = $value_2;
            }
            $object->setPostLogoutRedirectUris($values_2);
            unset($data['post_logout_redirect_uris']);
        }
        elseif (\array_key_exists('post_logout_redirect_uris', $data) && $data['post_logout_redirect_uris'] === null) {
            $object->setPostLogoutRedirectUris(null);
            unset($data['post_logout_redirect_uris']);
        }
        if (\array_key_exists('slug', $data) && $data['slug'] !== null) {
            $object->setSlug($data['slug']);
            unset($data['slug']);
        }
        elseif (\array_key_exists('slug', $data) && $data['slug'] === null) {
            $object->setSlug(null);
            unset($data['slug']);
        }
        if (\array_key_exists('declared_scopes', $data) && $data['declared_scopes'] !== null) {
            $values_3 = [];
            foreach ($data['declared_scopes'] as $value_3) {
                $values_3[] = $value_3;
            }
            $object->setDeclaredScopes($values_3);
            unset($data['declared_scopes']);
        }
        elseif (\array_key_exists('declared_scopes', $data) && $data['declared_scopes'] === null) {
            $object->setDeclaredScopes(null);
            unset($data['declared_scopes']);
        }
        foreach ($data as $key => $value_4) {
            if (preg_match('/.*/', (string) $key)) {
                $object[$key] = $value_4;
            }
        }
        return $object;
    }
    public function normalize(mixed $data, ?string $format = null, array $context = []): array|string|int|float|bool|\ArrayObject|null
    {
        $dataArray = [];
        if ($data->isInitialized('clientId') && null !== $data->getClientId()) {
            $dataArray['client_id'] = $data->getClientId();
        }
        if ($data->isInitialized('clientName') && null !== $data->getClientName()) {
            $dataArray['client_name'] = $data->getClientName();
        }
        if ($data->isInitialized('redirectUris') && null !== $data->getRedirectUris()) {
            $values = [];
            foreach ($data->getRedirectUris() as $value) {
                $values[] = $value;
            }
            $dataArray['redirect_uris'] = $values;
        }
        if ($data->isInitialized('createdAt') && null !== $data->getCreatedAt()) {
            $dataArray['created_at'] = $data->getCreatedAt();
        }
        if ($data->isInitialized('isConfidential') && null !== $data->getIsConfidential()) {
            $dataArray['is_confidential'] = $data->getIsConfidential();
        }
        if ($data->isInitialized('grantTypes') && null !== $data->getGrantTypes()) {
            $values_1 = [];
            foreach ($data->getGrantTypes() as $value_1) {
                $values_1[] = $value_1;
            }
            $dataArray['grant_types'] = $values_1;
        }
        if ($data->isInitialized('accessTokenAuthorization') && null !== $data->getAccessTokenAuthorization()) {
            $dataArray['access_token_authorization'] = $data->getAccessTokenAuthorization();
        }
        if ($data->isInitialized('idTokenSignedResponseAlg') && null !== $data->getIdTokenSignedResponseAlg()) {
            $dataArray['id_token_signed_response_alg'] = $data->getIdTokenSignedResponseAlg();
        }
        if ($data->isInitialized('clientSecret') && null !== $data->getClientSecret()) {
            $dataArray['client_secret'] = $data->getClientSecret();
        }
        if ($data->isInitialized('dpopBoundAccessTokens') && null !== $data->getDpopBoundAccessTokens()) {
            $dataArray['dpop_bound_access_tokens'] = $data->getDpopBoundAccessTokens();
        }
        if ($data->isInitialized('requirePkce') && null !== $data->getRequirePkce()) {
            $dataArray['require_pkce'] = $data->getRequirePkce();
        }
        if ($data->isInitialized('trustLevel') && null !== $data->getTrustLevel()) {
            $dataArray['trust_level'] = $data->getTrustLevel();
        }
        if ($data->isInitialized('requireConsent') && null !== $data->getRequireConsent()) {
            $dataArray['require_consent'] = $data->getRequireConsent();
        }
        if ($data->isInitialized('backchannelLogoutUri') && null !== $data->getBackchannelLogoutUri()) {
            $dataArray['backchannel_logout_uri'] = $data->getBackchannelLogoutUri();
        }
        if ($data->isInitialized('frontchannelLogoutUri') && null !== $data->getFrontchannelLogoutUri()) {
            $dataArray['frontchannel_logout_uri'] = $data->getFrontchannelLogoutUri();
        }
        if ($data->isInitialized('postLogoutRedirectUris') && null !== $data->getPostLogoutRedirectUris()) {
            $values_2 = [];
            foreach ($data->getPostLogoutRedirectUris() as $value_2) {
                $values_2[] = $value_2;
            }
            $dataArray['post_logout_redirect_uris'] = $values_2;
        }
        if ($data->isInitialized('slug') && null !== $data->getSlug()) {
            $dataArray['slug'] = $data->getSlug();
        }
        if ($data->isInitialized('declaredScopes') && null !== $data->getDeclaredScopes()) {
            $values_3 = [];
            foreach ($data->getDeclaredScopes() as $value_3) {
                $values_3[] = $value_3;
            }
            $dataArray['declared_scopes'] = $values_3;
        }
        foreach ($data->additionalPropertyEntries() as $key => $value_4) {
            if (preg_match('/.*/', (string) $key)) {
                $dataArray[$key] = $value_4;
            }
        }
        return $dataArray;
    }
    public function getSupportedTypes(?string $format = null): array
    {
        return [\Hearth\Generated\Admin\Model\V1OAuthClient::class => false];
    }
}