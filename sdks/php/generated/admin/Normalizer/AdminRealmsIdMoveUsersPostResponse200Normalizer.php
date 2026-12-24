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
class AdminRealmsIdMoveUsersPostResponse200Normalizer implements DenormalizerInterface, NormalizerInterface, DenormalizerAwareInterface, NormalizerAwareInterface
{
    use DenormalizerAwareTrait;
    use NormalizerAwareTrait;
    use CheckArray;
    use ValidatorTrait;
    public function supportsDenormalization(mixed $data, string $type, ?string $format = null, array $context = []): bool
    {
        return $type === \Hearth\Generated\Admin\Model\AdminRealmsIdMoveUsersPostResponse200::class;
    }
    public function supportsNormalization(mixed $data, ?string $format = null, array $context = []): bool
    {
        return is_object($data) && get_class($data) === \Hearth\Generated\Admin\Model\AdminRealmsIdMoveUsersPostResponse200::class;
    }
    public function denormalize(mixed $data, string $type, ?string $format = null, array $context = []): mixed
    {
        $object = new \Hearth\Generated\Admin\Model\AdminRealmsIdMoveUsersPostResponse200();
        if (null === $data || false === \is_array($data)) {
            return $object;
        }
        if (isset($data['$ref']) && !isset($data['type']) && !isset($data['properties']) && !isset($data['allOf'])) {
            return new Reference($data['$ref'], $context['document-origin']);
        }
        if (isset($data['$recursiveRef'])) {
            return new Reference($data['$recursiveRef'], $context['document-origin']);
        }
        if (\array_key_exists('done', $data) && $data['done'] !== null) {
            $object->setDone($data['done']);
            unset($data['done']);
        }
        elseif (\array_key_exists('done', $data) && $data['done'] === null) {
            $object->setDone(null);
            unset($data['done']);
        }
        if (\array_key_exists('left', $data) && $data['left'] !== null) {
            $values = [];
            foreach ($data['left'] as $value) {
                $values[] = $value;
            }
            $object->setLeft($values);
            unset($data['left']);
        }
        elseif (\array_key_exists('left', $data) && $data['left'] === null) {
            $object->setLeft(null);
            unset($data['left']);
        }
        if (\array_key_exists('not_copied', $data) && $data['not_copied'] !== null) {
            $values_1 = [];
            foreach ($data['not_copied'] as $value_1) {
                $values_1[] = $value_1;
            }
            $object->setNotCopied($values_1);
            unset($data['not_copied']);
        }
        elseif (\array_key_exists('not_copied', $data) && $data['not_copied'] === null) {
            $object->setNotCopied(null);
            unset($data['not_copied']);
        }
        if (\array_key_exists('organizations', $data) && $data['organizations'] !== null) {
            $values_2 = [];
            foreach ($data['organizations'] as $value_2) {
                $values_2[] = $value_2;
            }
            $object->setOrganizations($values_2);
            unset($data['organizations']);
        }
        elseif (\array_key_exists('organizations', $data) && $data['organizations'] === null) {
            $object->setOrganizations(null);
            unset($data['organizations']);
        }
        if (\array_key_exists('next', $data) && $data['next'] !== null) {
            $object->setNext($data['next']);
            unset($data['next']);
        }
        elseif (\array_key_exists('next', $data) && $data['next'] === null) {
            $object->setNext(null);
            unset($data['next']);
        }
        foreach ($data as $key => $value_3) {
            if (preg_match('/.*/', (string) $key)) {
                $object[$key] = $value_3;
            }
        }
        return $object;
    }
    public function normalize(mixed $data, ?string $format = null, array $context = []): array|string|int|float|bool|\ArrayObject|null
    {
        $dataArray = [];
        $dataArray['done'] = $data->getDone();
        $values = [];
        foreach ($data->getLeft() as $value) {
            $values[] = $value;
        }
        $dataArray['left'] = $values;
        $values_1 = [];
        foreach ($data->getNotCopied() as $value_1) {
            $values_1[] = $value_1;
        }
        $dataArray['not_copied'] = $values_1;
        $values_2 = [];
        foreach ($data->getOrganizations() as $value_2) {
            $values_2[] = $value_2;
        }
        $dataArray['organizations'] = $values_2;
        $dataArray['next'] = $data->getNext();
        foreach ($data->additionalPropertyEntries() as $key => $value_3) {
            if (preg_match('/.*/', (string) $key)) {
                $dataArray[$key] = $value_3;
            }
        }
        return $dataArray;
    }
    public function getSupportedTypes(?string $format = null): array
    {
        return [\Hearth\Generated\Admin\Model\AdminRealmsIdMoveUsersPostResponse200::class => false];
    }
}