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
class AdminRealmsIdMoveUsersPostBodyNormalizer implements DenormalizerInterface, NormalizerInterface, DenormalizerAwareInterface, NormalizerAwareInterface
{
    use DenormalizerAwareTrait;
    use NormalizerAwareTrait;
    use CheckArray;
    use ValidatorTrait;
    public function supportsDenormalization(mixed $data, string $type, ?string $format = null, array $context = []): bool
    {
        return $type === \Hearth\Generated\Admin\Model\AdminRealmsIdMoveUsersPostBody::class;
    }
    public function supportsNormalization(mixed $data, ?string $format = null, array $context = []): bool
    {
        return is_object($data) && get_class($data) === \Hearth\Generated\Admin\Model\AdminRealmsIdMoveUsersPostBody::class;
    }
    public function denormalize(mixed $data, string $type, ?string $format = null, array $context = []): mixed
    {
        $object = new \Hearth\Generated\Admin\Model\AdminRealmsIdMoveUsersPostBody();
        if (null === $data || false === \is_array($data)) {
            return $object;
        }
        if (isset($data['$ref']) && !isset($data['type']) && !isset($data['properties']) && !isset($data['allOf'])) {
            return new Reference($data['$ref'], $context['document-origin']);
        }
        if (isset($data['$recursiveRef'])) {
            return new Reference($data['$recursiveRef'], $context['document-origin']);
        }
        if (\array_key_exists('copy', $data) && \is_int($data['copy'])) {
            $data['copy'] = (bool) $data['copy'];
        }
        if (\array_key_exists('without_organizations', $data) && \is_int($data['without_organizations'])) {
            $data['without_organizations'] = (bool) $data['without_organizations'];
        }
        if (\array_key_exists('skip_existing', $data) && \is_int($data['skip_existing'])) {
            $data['skip_existing'] = (bool) $data['skip_existing'];
        }
        if (\array_key_exists('destination', $data) && $data['destination'] !== null) {
            $object->setDestination($data['destination']);
            unset($data['destination']);
        }
        elseif (\array_key_exists('destination', $data) && $data['destination'] === null) {
            $object->setDestination(null);
            unset($data['destination']);
        }
        if (\array_key_exists('copy', $data) && $data['copy'] !== null) {
            $object->setCopy($data['copy']);
            unset($data['copy']);
        }
        elseif (\array_key_exists('copy', $data) && $data['copy'] === null) {
            $object->setCopy(null);
            unset($data['copy']);
        }
        if (\array_key_exists('without_organizations', $data) && $data['without_organizations'] !== null) {
            $object->setWithoutOrganizations($data['without_organizations']);
            unset($data['without_organizations']);
        }
        elseif (\array_key_exists('without_organizations', $data) && $data['without_organizations'] === null) {
            $object->setWithoutOrganizations(null);
            unset($data['without_organizations']);
        }
        if (\array_key_exists('skip_existing', $data) && $data['skip_existing'] !== null) {
            $object->setSkipExisting($data['skip_existing']);
            unset($data['skip_existing']);
        }
        elseif (\array_key_exists('skip_existing', $data) && $data['skip_existing'] === null) {
            $object->setSkipExisting(null);
            unset($data['skip_existing']);
        }
        if (\array_key_exists('after', $data) && $data['after'] !== null) {
            $object->setAfter($data['after']);
            unset($data['after']);
        }
        elseif (\array_key_exists('after', $data) && $data['after'] === null) {
            $object->setAfter(null);
            unset($data['after']);
        }
        if (\array_key_exists('limit', $data) && $data['limit'] !== null) {
            $object->setLimit($data['limit']);
            unset($data['limit']);
        }
        elseif (\array_key_exists('limit', $data) && $data['limit'] === null) {
            $object->setLimit(null);
            unset($data['limit']);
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
        $dataArray['destination'] = $data->getDestination();
        if ($data->isInitialized('copy') && null !== $data->getCopy()) {
            $dataArray['copy'] = $data->getCopy();
        }
        if ($data->isInitialized('withoutOrganizations') && null !== $data->getWithoutOrganizations()) {
            $dataArray['without_organizations'] = $data->getWithoutOrganizations();
        }
        if ($data->isInitialized('skipExisting') && null !== $data->getSkipExisting()) {
            $dataArray['skip_existing'] = $data->getSkipExisting();
        }
        if ($data->isInitialized('after') && null !== $data->getAfter()) {
            $dataArray['after'] = $data->getAfter();
        }
        if ($data->isInitialized('limit') && null !== $data->getLimit()) {
            $dataArray['limit'] = $data->getLimit();
        }
        foreach ($data->additionalPropertyEntries() as $key => $value) {
            if (preg_match('/.*/', (string) $key)) {
                $dataArray[$key] = $value;
            }
        }
        return $dataArray;
    }
    public function getSupportedTypes(?string $format = null): array
    {
        return [\Hearth\Generated\Admin\Model\AdminRealmsIdMoveUsersPostBody::class => false];
    }
}