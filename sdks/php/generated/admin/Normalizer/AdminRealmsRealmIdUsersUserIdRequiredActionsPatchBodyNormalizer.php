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
class AdminRealmsRealmIdUsersUserIdRequiredActionsPatchBodyNormalizer implements DenormalizerInterface, NormalizerInterface, DenormalizerAwareInterface, NormalizerAwareInterface
{
    use DenormalizerAwareTrait;
    use NormalizerAwareTrait;
    use CheckArray;
    use ValidatorTrait;
    public function supportsDenormalization(mixed $data, string $type, ?string $format = null, array $context = []): bool
    {
        return $type === \Hearth\Generated\Admin\Model\AdminRealmsRealmIdUsersUserIdRequiredActionsPatchBody::class;
    }
    public function supportsNormalization(mixed $data, ?string $format = null, array $context = []): bool
    {
        return is_object($data) && get_class($data) === \Hearth\Generated\Admin\Model\AdminRealmsRealmIdUsersUserIdRequiredActionsPatchBody::class;
    }
    public function denormalize(mixed $data, string $type, ?string $format = null, array $context = []): mixed
    {
        $object = new \Hearth\Generated\Admin\Model\AdminRealmsRealmIdUsersUserIdRequiredActionsPatchBody();
        if (null === $data || false === \is_array($data)) {
            return $object;
        }
        if (isset($data['$ref']) && !isset($data['type']) && !isset($data['properties']) && !isset($data['allOf'])) {
            return new Reference($data['$ref'], $context['document-origin']);
        }
        if (isset($data['$recursiveRef'])) {
            return new Reference($data['$recursiveRef'], $context['document-origin']);
        }
        if (\array_key_exists('add', $data) && $data['add'] !== null) {
            $values = [];
            foreach ($data['add'] as $value) {
                $values[] = $value;
            }
            $object->setAdd($values);
            unset($data['add']);
        }
        elseif (\array_key_exists('add', $data) && $data['add'] === null) {
            $object->setAdd(null);
            unset($data['add']);
        }
        if (\array_key_exists('remove', $data) && $data['remove'] !== null) {
            $values_1 = [];
            foreach ($data['remove'] as $value_1) {
                $values_1[] = $value_1;
            }
            $object->setRemove($values_1);
            unset($data['remove']);
        }
        elseif (\array_key_exists('remove', $data) && $data['remove'] === null) {
            $object->setRemove(null);
            unset($data['remove']);
        }
        foreach ($data as $key => $value_2) {
            if (preg_match('/.*/', (string) $key)) {
                $object[$key] = $value_2;
            }
        }
        return $object;
    }
    public function normalize(mixed $data, ?string $format = null, array $context = []): array|string|int|float|bool|\ArrayObject|null
    {
        $dataArray = [];
        if ($data->isInitialized('add') && null !== $data->getAdd()) {
            $values = [];
            foreach ($data->getAdd() as $value) {
                $values[] = $value;
            }
            $dataArray['add'] = $values;
        }
        if ($data->isInitialized('remove') && null !== $data->getRemove()) {
            $values_1 = [];
            foreach ($data->getRemove() as $value_1) {
                $values_1[] = $value_1;
            }
            $dataArray['remove'] = $values_1;
        }
        foreach ($data->additionalPropertyEntries() as $key => $value_2) {
            if (preg_match('/.*/', (string) $key)) {
                $dataArray[$key] = $value_2;
            }
        }
        return $dataArray;
    }
    public function getSupportedTypes(?string $format = null): array
    {
        return [\Hearth\Generated\Admin\Model\AdminRealmsRealmIdUsersUserIdRequiredActionsPatchBody::class => false];
    }
}