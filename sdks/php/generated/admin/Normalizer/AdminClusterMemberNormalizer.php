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
class AdminClusterMemberNormalizer implements DenormalizerInterface, NormalizerInterface, DenormalizerAwareInterface, NormalizerAwareInterface
{
    use DenormalizerAwareTrait;
    use NormalizerAwareTrait;
    use CheckArray;
    use ValidatorTrait;
    public function supportsDenormalization(mixed $data, string $type, ?string $format = null, array $context = []): bool
    {
        return $type === \Hearth\Generated\Admin\Model\AdminClusterMember::class;
    }
    public function supportsNormalization(mixed $data, ?string $format = null, array $context = []): bool
    {
        return is_object($data) && get_class($data) === \Hearth\Generated\Admin\Model\AdminClusterMember::class;
    }
    public function denormalize(mixed $data, string $type, ?string $format = null, array $context = []): mixed
    {
        $object = new \Hearth\Generated\Admin\Model\AdminClusterMember();
        if (null === $data || false === \is_array($data)) {
            return $object;
        }
        if (isset($data['$ref']) && !isset($data['type']) && !isset($data['properties']) && !isset($data['allOf'])) {
            return new Reference($data['$ref'], $context['document-origin']);
        }
        if (isset($data['$recursiveRef'])) {
            return new Reference($data['$recursiveRef'], $context['document-origin']);
        }
        if (\array_key_exists('node_id', $data) && $data['node_id'] !== null) {
            $object->setNodeId($data['node_id']);
        }
        elseif (\array_key_exists('node_id', $data) && $data['node_id'] === null) {
            $object->setNodeId(null);
        }
        if (\array_key_exists('address', $data) && $data['address'] !== null) {
            $object->setAddress($data['address']);
        }
        elseif (\array_key_exists('address', $data) && $data['address'] === null) {
            $object->setAddress(null);
        }
        if (\array_key_exists('role', $data) && $data['role'] !== null) {
            $object->setRole($data['role']);
        }
        elseif (\array_key_exists('role', $data) && $data['role'] === null) {
            $object->setRole(null);
        }
        if (\array_key_exists('matched_index', $data) && $data['matched_index'] !== null) {
            $object->setMatchedIndex($data['matched_index']);
        }
        elseif (\array_key_exists('matched_index', $data) && $data['matched_index'] === null) {
            $object->setMatchedIndex(null);
        }
        if (\array_key_exists('lag', $data) && $data['lag'] !== null) {
            $object->setLag($data['lag']);
        }
        elseif (\array_key_exists('lag', $data) && $data['lag'] === null) {
            $object->setLag(null);
        }
        if (\array_key_exists('last_contact_ms', $data) && $data['last_contact_ms'] !== null) {
            $object->setLastContactMs($data['last_contact_ms']);
        }
        elseif (\array_key_exists('last_contact_ms', $data) && $data['last_contact_ms'] === null) {
            $object->setLastContactMs(null);
        }
        return $object;
    }
    public function normalize(mixed $data, ?string $format = null, array $context = []): array|string|int|float|bool|\ArrayObject|null
    {
        $dataArray = [];
        $dataArray['node_id'] = $data->getNodeId();
        $dataArray['address'] = $data->getAddress();
        $dataArray['role'] = $data->getRole();
        $dataArray['matched_index'] = $data->getMatchedIndex();
        $dataArray['lag'] = $data->getLag();
        $dataArray['last_contact_ms'] = $data->getLastContactMs();
        return $dataArray;
    }
    public function getSupportedTypes(?string $format = null): array
    {
        return [\Hearth\Generated\Admin\Model\AdminClusterMember::class => false];
    }
}