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
class AdminRestoreAnswerNormalizer implements DenormalizerInterface, NormalizerInterface, DenormalizerAwareInterface, NormalizerAwareInterface
{
    use DenormalizerAwareTrait;
    use NormalizerAwareTrait;
    use CheckArray;
    use ValidatorTrait;
    public function supportsDenormalization(mixed $data, string $type, ?string $format = null, array $context = []): bool
    {
        return $type === \Hearth\Generated\Admin\Model\AdminRestoreAnswer::class;
    }
    public function supportsNormalization(mixed $data, ?string $format = null, array $context = []): bool
    {
        return is_object($data) && get_class($data) === \Hearth\Generated\Admin\Model\AdminRestoreAnswer::class;
    }
    public function denormalize(mixed $data, string $type, ?string $format = null, array $context = []): mixed
    {
        $object = new \Hearth\Generated\Admin\Model\AdminRestoreAnswer();
        if (null === $data || false === \is_array($data)) {
            return $object;
        }
        if (isset($data['$ref']) && !isset($data['type']) && !isset($data['properties']) && !isset($data['allOf'])) {
            return new Reference($data['$ref'], $context['document-origin']);
        }
        if (isset($data['$recursiveRef'])) {
            return new Reference($data['$recursiveRef'], $context['document-origin']);
        }
        if (\array_key_exists('dry_run', $data) && \is_int($data['dry_run'])) {
            $data['dry_run'] = (bool) $data['dry_run'];
        }
        if (\array_key_exists('realms_restored', $data) && $data['realms_restored'] !== null) {
            $object->setRealmsRestored($data['realms_restored']);
            unset($data['realms_restored']);
        }
        elseif (\array_key_exists('realms_restored', $data) && $data['realms_restored'] === null) {
            $object->setRealmsRestored(null);
            unset($data['realms_restored']);
        }
        if (\array_key_exists('records_not_restored', $data) && $data['records_not_restored'] !== null) {
            $object->setRecordsNotRestored($data['records_not_restored']);
            unset($data['records_not_restored']);
        }
        elseif (\array_key_exists('records_not_restored', $data) && $data['records_not_restored'] === null) {
            $object->setRecordsNotRestored(null);
            unset($data['records_not_restored']);
        }
        if (\array_key_exists('counts', $data) && $data['counts'] !== null) {
            $values = new \Hearth\Generated\Admin\Runtime\JsonObject();
            foreach ($data['counts'] as $key => $value) {
                $values_1 = new \Hearth\Generated\Admin\Runtime\JsonObject();
                foreach ($value as $key_1 => $value_1) {
                    $values_1[$key_1] = $this->denormalizer->denormalize($value_1, \Hearth\Generated\Admin\Model\AdminRestoreAnswerCountsItemItem::class, 'json', $context);
                }
                $values[$key] = $values_1;
            }
            $object->setCounts($values);
            unset($data['counts']);
        }
        elseif (\array_key_exists('counts', $data) && $data['counts'] === null) {
            $object->setCounts(null);
            unset($data['counts']);
        }
        if (\array_key_exists('returned', $data) && $data['returned'] !== null) {
            $values_2 = [];
            foreach ($data['returned'] as $value_2) {
                $values_2[] = $this->denormalizer->denormalize($value_2, \Hearth\Generated\Admin\Model\AdminRestoreAnswerReturnedItem::class, 'json', $context);
            }
            $object->setReturned($values_2);
            unset($data['returned']);
        }
        elseif (\array_key_exists('returned', $data) && $data['returned'] === null) {
            $object->setReturned(null);
            unset($data['returned']);
        }
        if (\array_key_exists('errors', $data) && $data['errors'] !== null) {
            $values_3 = [];
            foreach ($data['errors'] as $value_3) {
                $values_3[] = $this->denormalizer->denormalize($value_3, \Hearth\Generated\Admin\Model\AdminRestoreAnswerErrorsItem::class, 'json', $context);
            }
            $object->setErrors($values_3);
            unset($data['errors']);
        }
        elseif (\array_key_exists('errors', $data) && $data['errors'] === null) {
            $object->setErrors(null);
            unset($data['errors']);
        }
        if (\array_key_exists('errors_not_listed', $data) && $data['errors_not_listed'] !== null) {
            $values_4 = [];
            foreach ($data['errors_not_listed'] as $value_4) {
                $values_4[] = $this->denormalizer->denormalize($value_4, \Hearth\Generated\Admin\Model\AdminRestoreAnswerErrorsNotListedItem::class, 'json', $context);
            }
            $object->setErrorsNotListed($values_4);
            unset($data['errors_not_listed']);
        }
        elseif (\array_key_exists('errors_not_listed', $data) && $data['errors_not_listed'] === null) {
            $object->setErrorsNotListed(null);
            unset($data['errors_not_listed']);
        }
        if (\array_key_exists('dry_run', $data) && $data['dry_run'] !== null) {
            $object->setDryRun($data['dry_run']);
            unset($data['dry_run']);
        }
        elseif (\array_key_exists('dry_run', $data) && $data['dry_run'] === null) {
            $object->setDryRun(null);
            unset($data['dry_run']);
        }
        foreach ($data as $key_2 => $value_5) {
            if (preg_match('/.*/', (string) $key_2)) {
                $object[$key_2] = $value_5;
            }
        }
        return $object;
    }
    public function normalize(mixed $data, ?string $format = null, array $context = []): array|string|int|float|bool|\ArrayObject|null
    {
        $dataArray = [];
        $dataArray['realms_restored'] = $data->getRealmsRestored();
        $dataArray['records_not_restored'] = $data->getRecordsNotRestored();
        $values = new \Hearth\Generated\Admin\Runtime\JsonObject();
        foreach ($data->getCounts() as $key => $value) {
            $values_1 = new \Hearth\Generated\Admin\Runtime\JsonObject();
            foreach ($value as $key_1 => $value_1) {
                $values_1[$key_1] = $value_1 === null ? null : new \Hearth\Generated\Admin\Runtime\JsonObject($this->normalizer->normalize($value_1, 'json', $context));
            }
            $values[$key] = $values_1;
        }
        $dataArray['counts'] = $values;
        $values_2 = [];
        foreach ($data->getReturned() as $value_2) {
            $values_2[] = $value_2 === null ? null : new \Hearth\Generated\Admin\Runtime\JsonObject($this->normalizer->normalize($value_2, 'json', $context));
        }
        $dataArray['returned'] = $values_2;
        $values_3 = [];
        foreach ($data->getErrors() as $value_3) {
            $values_3[] = $value_3 === null ? null : new \Hearth\Generated\Admin\Runtime\JsonObject($this->normalizer->normalize($value_3, 'json', $context));
        }
        $dataArray['errors'] = $values_3;
        $values_4 = [];
        foreach ($data->getErrorsNotListed() as $value_4) {
            $values_4[] = $value_4 === null ? null : new \Hearth\Generated\Admin\Runtime\JsonObject($this->normalizer->normalize($value_4, 'json', $context));
        }
        $dataArray['errors_not_listed'] = $values_4;
        $dataArray['dry_run'] = $data->getDryRun();
        foreach ($data->additionalPropertyEntries() as $key_2 => $value_5) {
            if (preg_match('/.*/', (string) $key_2)) {
                $dataArray[$key_2] = $value_5;
            }
        }
        return $dataArray;
    }
    public function getSupportedTypes(?string $format = null): array
    {
        return [\Hearth\Generated\Admin\Model\AdminRestoreAnswer::class => false];
    }
}