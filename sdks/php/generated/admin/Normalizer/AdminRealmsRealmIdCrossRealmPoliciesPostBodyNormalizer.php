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
class AdminRealmsRealmIdCrossRealmPoliciesPostBodyNormalizer implements DenormalizerInterface, NormalizerInterface, DenormalizerAwareInterface, NormalizerAwareInterface
{
    use DenormalizerAwareTrait;
    use NormalizerAwareTrait;
    use CheckArray;
    use ValidatorTrait;
    public function supportsDenormalization(mixed $data, string $type, ?string $format = null, array $context = []): bool
    {
        return $type === \Hearth\Generated\Admin\Model\AdminRealmsRealmIdCrossRealmPoliciesPostBody::class;
    }
    public function supportsNormalization(mixed $data, ?string $format = null, array $context = []): bool
    {
        return is_object($data) && get_class($data) === \Hearth\Generated\Admin\Model\AdminRealmsRealmIdCrossRealmPoliciesPostBody::class;
    }
    public function denormalize(mixed $data, string $type, ?string $format = null, array $context = []): mixed
    {
        $object = new \Hearth\Generated\Admin\Model\AdminRealmsRealmIdCrossRealmPoliciesPostBody();
        if (null === $data || false === \is_array($data)) {
            return $object;
        }
        if (isset($data['$ref']) && !isset($data['type']) && !isset($data['properties']) && !isset($data['allOf'])) {
            return new Reference($data['$ref'], $context['document-origin']);
        }
        if (isset($data['$recursiveRef'])) {
            return new Reference($data['$recursiveRef'], $context['document-origin']);
        }
        if (\array_key_exists('source_realm_id', $data) && $data['source_realm_id'] !== null) {
            $object->setSourceRealmId($data['source_realm_id']);
            unset($data['source_realm_id']);
        }
        elseif (\array_key_exists('source_realm_id', $data) && $data['source_realm_id'] === null) {
            $object->setSourceRealmId(null);
            unset($data['source_realm_id']);
        }
        if (\array_key_exists('allowed_capabilities', $data) && $data['allowed_capabilities'] !== null) {
            $values = [];
            foreach ($data['allowed_capabilities'] as $value) {
                $values[] = $value;
            }
            $object->setAllowedCapabilities($values);
            unset($data['allowed_capabilities']);
        }
        elseif (\array_key_exists('allowed_capabilities', $data) && $data['allowed_capabilities'] === null) {
            $object->setAllowedCapabilities(null);
            unset($data['allowed_capabilities']);
        }
        if (\array_key_exists('expires_in_secs', $data) && $data['expires_in_secs'] !== null) {
            $object->setExpiresInSecs($data['expires_in_secs']);
            unset($data['expires_in_secs']);
        }
        elseif (\array_key_exists('expires_in_secs', $data) && $data['expires_in_secs'] === null) {
            $object->setExpiresInSecs(null);
            unset($data['expires_in_secs']);
        }
        foreach ($data as $key => $value_1) {
            if (preg_match('/.*/', (string) $key)) {
                $object[$key] = $value_1;
            }
        }
        return $object;
    }
    public function normalize(mixed $data, ?string $format = null, array $context = []): array|string|int|float|bool|\ArrayObject|null
    {
        $dataArray = [];
        $dataArray['source_realm_id'] = $data->getSourceRealmId();
        $values = [];
        foreach ($data->getAllowedCapabilities() as $value) {
            $values[] = $value;
        }
        $dataArray['allowed_capabilities'] = $values;
        if ($data->isInitialized('expiresInSecs') && null !== $data->getExpiresInSecs()) {
            $dataArray['expires_in_secs'] = $data->getExpiresInSecs();
        }
        foreach ($data->additionalPropertyEntries() as $key => $value_1) {
            if (preg_match('/.*/', (string) $key)) {
                $dataArray[$key] = $value_1;
            }
        }
        return $dataArray;
    }
    public function getSupportedTypes(?string $format = null): array
    {
        return [\Hearth\Generated\Admin\Model\AdminRealmsRealmIdCrossRealmPoliciesPostBody::class => false];
    }
}