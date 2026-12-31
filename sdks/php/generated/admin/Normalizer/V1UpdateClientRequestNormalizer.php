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
class V1UpdateClientRequestNormalizer implements DenormalizerInterface, NormalizerInterface, DenormalizerAwareInterface, NormalizerAwareInterface
{
    use DenormalizerAwareTrait;
    use NormalizerAwareTrait;
    use CheckArray;
    use ValidatorTrait;
    public function supportsDenormalization(mixed $data, string $type, ?string $format = null, array $context = []): bool
    {
        return $type === \Hearth\Generated\Admin\Model\V1UpdateClientRequest::class;
    }
    public function supportsNormalization(mixed $data, ?string $format = null, array $context = []): bool
    {
        return is_object($data) && get_class($data) === \Hearth\Generated\Admin\Model\V1UpdateClientRequest::class;
    }
    public function denormalize(mixed $data, string $type, ?string $format = null, array $context = []): mixed
    {
        $object = new \Hearth\Generated\Admin\Model\V1UpdateClientRequest();
        if (null === $data || false === \is_array($data)) {
            return $object;
        }
        if (isset($data['$ref']) && !isset($data['type']) && !isset($data['properties']) && !isset($data['allOf'])) {
            return new Reference($data['$ref'], $context['document-origin']);
        }
        if (isset($data['$recursiveRef'])) {
            return new Reference($data['$recursiveRef'], $context['document-origin']);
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
        if (\array_key_exists('mfa_required', $data) && \is_int($data['mfa_required'])) {
            $data['mfa_required'] = (bool) $data['mfa_required'];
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
        if (\array_key_exists('trust_level', $data) && $data['trust_level'] !== null) {
            $object->setTrustLevel($data['trust_level']);
            unset($data['trust_level']);
        }
        elseif (\array_key_exists('trust_level', $data) && $data['trust_level'] === null) {
            $object->setTrustLevel(null);
            unset($data['trust_level']);
        }
        if (\array_key_exists('id_token_signed_response_alg', $data) && $data['id_token_signed_response_alg'] !== null) {
            $object->setIdTokenSignedResponseAlg($data['id_token_signed_response_alg']);
            unset($data['id_token_signed_response_alg']);
        }
        elseif (\array_key_exists('id_token_signed_response_alg', $data) && $data['id_token_signed_response_alg'] === null) {
            $object->setIdTokenSignedResponseAlg(null);
            unset($data['id_token_signed_response_alg']);
        }
        if (\array_key_exists('jwks', $data) && $data['jwks'] !== null) {
            $values_2 = new \Hearth\Generated\Admin\Runtime\JsonObject();
            foreach ($data['jwks'] as $key => $value_2) {
                $values_2[$key] = $value_2;
            }
            $object->setJwks($values_2);
            unset($data['jwks']);
        }
        elseif (\array_key_exists('jwks', $data) && $data['jwks'] === null) {
            $object->setJwks(null);
            unset($data['jwks']);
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
        if (\array_key_exists('require_consent', $data) && $data['require_consent'] !== null) {
            $object->setRequireConsent($data['require_consent']);
            unset($data['require_consent']);
        }
        elseif (\array_key_exists('require_consent', $data) && $data['require_consent'] === null) {
            $object->setRequireConsent(null);
            unset($data['require_consent']);
        }
        if (\array_key_exists('mfa_required', $data) && $data['mfa_required'] !== null) {
            $object->setMfaRequired($data['mfa_required']);
            unset($data['mfa_required']);
        }
        elseif (\array_key_exists('mfa_required', $data) && $data['mfa_required'] === null) {
            $object->setMfaRequired(null);
            unset($data['mfa_required']);
        }
        if (\array_key_exists('cors_origins', $data) && $data['cors_origins'] !== null) {
            $values_3 = [];
            foreach ($data['cors_origins'] as $value_3) {
                $values_3[] = $value_3;
            }
            $object->setCorsOrigins($values_3);
            unset($data['cors_origins']);
        }
        elseif (\array_key_exists('cors_origins', $data) && $data['cors_origins'] === null) {
            $object->setCorsOrigins(null);
            unset($data['cors_origins']);
        }
        if (\array_key_exists('post_logout_redirect_uris', $data) && $data['post_logout_redirect_uris'] !== null) {
            $values_4 = [];
            foreach ($data['post_logout_redirect_uris'] as $value_4) {
                $values_4[] = $value_4;
            }
            $object->setPostLogoutRedirectUris($values_4);
            unset($data['post_logout_redirect_uris']);
        }
        elseif (\array_key_exists('post_logout_redirect_uris', $data) && $data['post_logout_redirect_uris'] === null) {
            $object->setPostLogoutRedirectUris(null);
            unset($data['post_logout_redirect_uris']);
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
        if (\array_key_exists('token_exchange_clients', $data) && $data['token_exchange_clients'] !== null) {
            $values_5 = [];
            foreach ($data['token_exchange_clients'] as $value_5) {
                $values_5[] = $value_5;
            }
            $object->setTokenExchangeClients($values_5);
            unset($data['token_exchange_clients']);
        }
        elseif (\array_key_exists('token_exchange_clients', $data) && $data['token_exchange_clients'] === null) {
            $object->setTokenExchangeClients(null);
            unset($data['token_exchange_clients']);
        }
        if (\array_key_exists('assertion_public_key', $data) && $data['assertion_public_key'] !== null) {
            $object->setAssertionPublicKey($data['assertion_public_key']);
            unset($data['assertion_public_key']);
        }
        elseif (\array_key_exists('assertion_public_key', $data) && $data['assertion_public_key'] === null) {
            $object->setAssertionPublicKey(null);
            unset($data['assertion_public_key']);
        }
        foreach ($data as $key_1 => $value_6) {
            if (preg_match('/.*/', (string) $key_1)) {
                $object[$key_1] = $value_6;
            }
        }
        return $object;
    }
    public function normalize(mixed $data, ?string $format = null, array $context = []): array|string|int|float|bool|\ArrayObject|null
    {
        $dataArray = [];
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
        if ($data->isInitialized('trustLevel') && null !== $data->getTrustLevel()) {
            $dataArray['trust_level'] = $data->getTrustLevel();
        }
        if ($data->isInitialized('idTokenSignedResponseAlg') && null !== $data->getIdTokenSignedResponseAlg()) {
            $dataArray['id_token_signed_response_alg'] = $data->getIdTokenSignedResponseAlg();
        }
        if ($data->isInitialized('jwks') && null !== $data->getJwks()) {
            $values_2 = new \Hearth\Generated\Admin\Runtime\JsonObject();
            foreach ($data->getJwks() as $key => $value_2) {
                $values_2[$key] = $value_2;
            }
            $dataArray['jwks'] = $values_2;
        }
        if ($data->isInitialized('dpopBoundAccessTokens') && null !== $data->getDpopBoundAccessTokens()) {
            $dataArray['dpop_bound_access_tokens'] = $data->getDpopBoundAccessTokens();
        }
        if ($data->isInitialized('requirePkce') && null !== $data->getRequirePkce()) {
            $dataArray['require_pkce'] = $data->getRequirePkce();
        }
        if ($data->isInitialized('requireConsent') && null !== $data->getRequireConsent()) {
            $dataArray['require_consent'] = $data->getRequireConsent();
        }
        if ($data->isInitialized('mfaRequired') && null !== $data->getMfaRequired()) {
            $dataArray['mfa_required'] = $data->getMfaRequired();
        }
        if ($data->isInitialized('corsOrigins') && null !== $data->getCorsOrigins()) {
            $values_3 = [];
            foreach ($data->getCorsOrigins() as $value_3) {
                $values_3[] = $value_3;
            }
            $dataArray['cors_origins'] = $values_3;
        }
        if ($data->isInitialized('postLogoutRedirectUris') && null !== $data->getPostLogoutRedirectUris()) {
            $values_4 = [];
            foreach ($data->getPostLogoutRedirectUris() as $value_4) {
                $values_4[] = $value_4;
            }
            $dataArray['post_logout_redirect_uris'] = $values_4;
        }
        if ($data->isInitialized('backchannelLogoutUri') && null !== $data->getBackchannelLogoutUri()) {
            $dataArray['backchannel_logout_uri'] = $data->getBackchannelLogoutUri();
        }
        if ($data->isInitialized('frontchannelLogoutUri') && null !== $data->getFrontchannelLogoutUri()) {
            $dataArray['frontchannel_logout_uri'] = $data->getFrontchannelLogoutUri();
        }
        if ($data->isInitialized('tokenExchangeClients') && null !== $data->getTokenExchangeClients()) {
            $values_5 = [];
            foreach ($data->getTokenExchangeClients() as $value_5) {
                $values_5[] = $value_5;
            }
            $dataArray['token_exchange_clients'] = $values_5;
        }
        if ($data->isInitialized('assertionPublicKey') && null !== $data->getAssertionPublicKey()) {
            $dataArray['assertion_public_key'] = $data->getAssertionPublicKey();
        }
        foreach ($data->additionalPropertyEntries() as $key_1 => $value_6) {
            if (preg_match('/.*/', (string) $key_1)) {
                $dataArray[$key_1] = $value_6;
            }
        }
        return $dataArray;
    }
    public function getSupportedTypes(?string $format = null): array
    {
        return [\Hearth\Generated\Admin\Model\V1UpdateClientRequest::class => false];
    }
}