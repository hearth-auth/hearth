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
class AdminRestoreAnswerCountsItemItemNormalizer implements DenormalizerInterface, NormalizerInterface, DenormalizerAwareInterface, NormalizerAwareInterface
{
    use DenormalizerAwareTrait;
    use NormalizerAwareTrait;
    use CheckArray;
    use ValidatorTrait;
    public function supportsDenormalization(mixed $data, string $type, ?string $format = null, array $context = []): bool
    {
        return $type === \Hearth\Generated\Admin\Model\AdminRestoreAnswerCountsItemItem::class;
    }
    public function supportsNormalization(mixed $data, ?string $format = null, array $context = []): bool
    {
        return is_object($data) && get_class($data) === \Hearth\Generated\Admin\Model\AdminRestoreAnswerCountsItemItem::class;
    }
    public function denormalize(mixed $data, string $type, ?string $format = null, array $context = []): mixed
    {
        $object = new \Hearth\Generated\Admin\Model\AdminRestoreAnswerCountsItemItem();
        if (null === $data || false === \is_array($data)) {
            return $object;
        }
        if (isset($data['$ref']) && !isset($data['type']) && !isset($data['properties']) && !isset($data['allOf'])) {
            return new Reference($data['$ref'], $context['document-origin']);
        }
        if (isset($data['$recursiveRef'])) {
            return new Reference($data['$recursiveRef'], $context['document-origin']);
        }
        if (\array_key_exists('created', $data) && $data['created'] !== null) {
            $object->setCreated($data['created']);
            unset($data['created']);
        }
        elseif (\array_key_exists('created', $data) && $data['created'] === null) {
            $object->setCreated(null);
            unset($data['created']);
        }
        if (\array_key_exists('skipped', $data) && $data['skipped'] !== null) {
            $object->setSkipped($data['skipped']);
            unset($data['skipped']);
        }
        elseif (\array_key_exists('skipped', $data) && $data['skipped'] === null) {
            $object->setSkipped(null);
            unset($data['skipped']);
        }
        if (\array_key_exists('overwritten', $data) && $data['overwritten'] !== null) {
            $object->setOverwritten($data['overwritten']);
            unset($data['overwritten']);
        }
        elseif (\array_key_exists('overwritten', $data) && $data['overwritten'] === null) {
            $object->setOverwritten(null);
            unset($data['overwritten']);
        }
        if (\array_key_exists('errored', $data) && $data['errored'] !== null) {
            $object->setErrored($data['errored']);
            unset($data['errored']);
        }
        elseif (\array_key_exists('errored', $data) && $data['errored'] === null) {
            $object->setErrored(null);
            unset($data['errored']);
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
        $dataArray['created'] = $data->getCreated();
        $dataArray['skipped'] = $data->getSkipped();
        $dataArray['overwritten'] = $data->getOverwritten();
        $dataArray['errored'] = $data->getErrored();
        foreach ($data->additionalPropertyEntries() as $key => $value) {
            if (preg_match('/.*/', (string) $key)) {
                $dataArray[$key] = $value;
            }
        }
        return $dataArray;
    }
    public function getSupportedTypes(?string $format = null): array
    {
        return [\Hearth\Generated\Admin\Model\AdminRestoreAnswerCountsItemItem::class => false];
    }
}