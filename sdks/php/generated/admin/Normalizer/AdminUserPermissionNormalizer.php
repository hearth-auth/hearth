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
class AdminUserPermissionNormalizer implements DenormalizerInterface, NormalizerInterface, DenormalizerAwareInterface, NormalizerAwareInterface
{
    use DenormalizerAwareTrait;
    use NormalizerAwareTrait;
    use CheckArray;
    use ValidatorTrait;
    public function supportsDenormalization(mixed $data, string $type, ?string $format = null, array $context = []): bool
    {
        return $type === \Hearth\Generated\Admin\Model\AdminUserPermission::class;
    }
    public function supportsNormalization(mixed $data, ?string $format = null, array $context = []): bool
    {
        return is_object($data) && get_class($data) === \Hearth\Generated\Admin\Model\AdminUserPermission::class;
    }
    public function denormalize(mixed $data, string $type, ?string $format = null, array $context = []): mixed
    {
        $object = new \Hearth\Generated\Admin\Model\AdminUserPermission();
        if (null === $data || false === \is_array($data)) {
            return $object;
        }
        if (isset($data['$ref']) && !isset($data['type']) && !isset($data['properties']) && !isset($data['allOf'])) {
            return new Reference($data['$ref'], $context['document-origin']);
        }
        if (isset($data['$recursiveRef'])) {
            return new Reference($data['$recursiveRef'], $context['document-origin']);
        }
        if (\array_key_exists('permission', $data) && $data['permission'] !== null) {
            $object->setPermission($data['permission']);
            unset($data['permission']);
        }
        elseif (\array_key_exists('permission', $data) && $data['permission'] === null) {
            $object->setPermission(null);
            unset($data['permission']);
        }
        if (\array_key_exists('scope_type', $data) && $data['scope_type'] !== null) {
            $object->setScopeType($data['scope_type']);
            unset($data['scope_type']);
        }
        elseif (\array_key_exists('scope_type', $data) && $data['scope_type'] === null) {
            $object->setScopeType(null);
            unset($data['scope_type']);
        }
        if (\array_key_exists('org_id', $data) && $data['org_id'] !== null) {
            $object->setOrgId($data['org_id']);
            unset($data['org_id']);
        }
        elseif (\array_key_exists('org_id', $data) && $data['org_id'] === null) {
            $object->setOrgId(null);
            unset($data['org_id']);
        }
        if (\array_key_exists('granted_by', $data) && $data['granted_by'] !== null) {
            $object->setGrantedBy($data['granted_by']);
            unset($data['granted_by']);
        }
        elseif (\array_key_exists('granted_by', $data) && $data['granted_by'] === null) {
            $object->setGrantedBy(null);
            unset($data['granted_by']);
        }
        if (\array_key_exists('granted_at', $data) && $data['granted_at'] !== null) {
            $object->setGrantedAt($data['granted_at']);
            unset($data['granted_at']);
        }
        elseif (\array_key_exists('granted_at', $data) && $data['granted_at'] === null) {
            $object->setGrantedAt(null);
            unset($data['granted_at']);
        }
        foreach ($data as $key => $value) {
            if (preg_match('/.*/', (string) $key)) {
                $object[$key] = $value;
            }
        }
        return $object;
    }
    public function normalize(mixed $data, ?string $format = null, array $context = []): array|string|int|float|bool|\ArrayObject|null
    {
        $dataArray = [];
        $dataArray['permission'] = $data->getPermission();
        $dataArray['scope_type'] = $data->getScopeType();
        $dataArray['org_id'] = $data->getOrgId();
        $dataArray['granted_by'] = $data->getGrantedBy();
        $dataArray['granted_at'] = $data->getGrantedAt();
        foreach ($data->additionalPropertyEntries() as $key => $value) {
            if (preg_match('/.*/', (string) $key)) {
                $dataArray[$key] = $value;
            }
        }
        return $dataArray;
    }
    public function getSupportedTypes(?string $format = null): array
    {
        return [\Hearth\Generated\Admin\Model\AdminUserPermission::class => false];
    }
}