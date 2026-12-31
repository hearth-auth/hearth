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
class AdminClusterStatusNormalizer implements DenormalizerInterface, NormalizerInterface, DenormalizerAwareInterface, NormalizerAwareInterface
{
    use DenormalizerAwareTrait;
    use NormalizerAwareTrait;
    use CheckArray;
    use ValidatorTrait;
    public function supportsDenormalization(mixed $data, string $type, ?string $format = null, array $context = []): bool
    {
        return $type === \Hearth\Generated\Admin\Model\AdminClusterStatus::class;
    }
    public function supportsNormalization(mixed $data, ?string $format = null, array $context = []): bool
    {
        return is_object($data) && get_class($data) === \Hearth\Generated\Admin\Model\AdminClusterStatus::class;
    }
    public function denormalize(mixed $data, string $type, ?string $format = null, array $context = []): mixed
    {
        $object = new \Hearth\Generated\Admin\Model\AdminClusterStatus();
        if (null === $data || false === \is_array($data)) {
            return $object;
        }
        if (isset($data['$ref']) && !isset($data['type']) && !isset($data['properties']) && !isset($data['allOf'])) {
            return new Reference($data['$ref'], $context['document-origin']);
        }
        if (isset($data['$recursiveRef'])) {
            return new Reference($data['$recursiveRef'], $context['document-origin']);
        }
        if (\array_key_exists('peers_drift', $data) && \is_int($data['peers_drift'])) {
            $data['peers_drift'] = (bool) $data['peers_drift'];
        }
        if (\array_key_exists('role', $data) && $data['role'] !== null) {
            $object->setRole($data['role']);
            unset($data['role']);
        }
        elseif (\array_key_exists('role', $data) && $data['role'] === null) {
            $object->setRole(null);
            unset($data['role']);
        }
        if (\array_key_exists('term', $data) && $data['term'] !== null) {
            $object->setTerm($data['term']);
            unset($data['term']);
        }
        elseif (\array_key_exists('term', $data) && $data['term'] === null) {
            $object->setTerm(null);
            unset($data['term']);
        }
        if (\array_key_exists('last_applied_index', $data) && $data['last_applied_index'] !== null) {
            $object->setLastAppliedIndex($data['last_applied_index']);
            unset($data['last_applied_index']);
        }
        elseif (\array_key_exists('last_applied_index', $data) && $data['last_applied_index'] === null) {
            $object->setLastAppliedIndex(null);
            unset($data['last_applied_index']);
        }
        if (\array_key_exists('peers', $data) && $data['peers'] !== null) {
            $values = [];
            foreach ($data['peers'] as $value) {
                $values[] = $this->denormalizer->denormalize($value, \Hearth\Generated\Admin\Model\AdminClusterStatusPeersItem::class, 'json', $context);
            }
            $object->setPeers($values);
            unset($data['peers']);
        }
        elseif (\array_key_exists('peers', $data) && $data['peers'] === null) {
            $object->setPeers(null);
            unset($data['peers']);
        }
        if (\array_key_exists('peers_drift', $data) && $data['peers_drift'] !== null) {
            $object->setPeersDrift($data['peers_drift']);
            unset($data['peers_drift']);
        }
        elseif (\array_key_exists('peers_drift', $data) && $data['peers_drift'] === null) {
            $object->setPeersDrift(null);
            unset($data['peers_drift']);
        }
        if (\array_key_exists('config_not_applied', $data) && $data['config_not_applied'] !== null) {
            $values_1 = [];
            foreach ($data['config_not_applied'] as $value_1) {
                $values_1[] = $value_1;
            }
            $object->setConfigNotApplied($values_1);
            unset($data['config_not_applied']);
        }
        elseif (\array_key_exists('config_not_applied', $data) && $data['config_not_applied'] === null) {
            $object->setConfigNotApplied(null);
            unset($data['config_not_applied']);
        }
        if (\array_key_exists('config_differs', $data) && $data['config_differs'] !== null) {
            $object->setConfigDiffers($data['config_differs']);
            unset($data['config_differs']);
        }
        elseif (\array_key_exists('config_differs', $data) && $data['config_differs'] === null) {
            $object->setConfigDiffers(null);
            unset($data['config_differs']);
        }
        if (\array_key_exists('settings_not_ready', $data) && $data['settings_not_ready'] !== null) {
            $values_2 = [];
            foreach ($data['settings_not_ready'] as $value_2) {
                $values_2[] = $value_2;
            }
            $object->setSettingsNotReady($values_2);
            unset($data['settings_not_ready']);
        }
        elseif (\array_key_exists('settings_not_ready', $data) && $data['settings_not_ready'] === null) {
            $object->setSettingsNotReady(null);
            unset($data['settings_not_ready']);
        }
        if (\array_key_exists('settings_differ', $data) && $data['settings_differ'] !== null) {
            $values_3 = [];
            foreach ($data['settings_differ'] as $value_3) {
                $values_3[] = $value_3;
            }
            $object->setSettingsDiffer($values_3);
            unset($data['settings_differ']);
        }
        elseif (\array_key_exists('settings_differ', $data) && $data['settings_differ'] === null) {
            $object->setSettingsDiffer(null);
            unset($data['settings_differ']);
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
        $dataArray['role'] = $data->getRole();
        $dataArray['term'] = $data->getTerm();
        $dataArray['last_applied_index'] = $data->getLastAppliedIndex();
        $values = [];
        foreach ($data->getPeers() as $value) {
            $values[] = $value === null ? null : new \Hearth\Generated\Admin\Runtime\JsonObject($this->normalizer->normalize($value, 'json', $context));
        }
        $dataArray['peers'] = $values;
        $dataArray['peers_drift'] = $data->getPeersDrift();
        $values_1 = [];
        foreach ($data->getConfigNotApplied() as $value_1) {
            $values_1[] = $value_1;
        }
        $dataArray['config_not_applied'] = $values_1;
        $dataArray['config_differs'] = $data->getConfigDiffers();
        $values_2 = [];
        foreach ($data->getSettingsNotReady() as $value_2) {
            $values_2[] = $value_2;
        }
        $dataArray['settings_not_ready'] = $values_2;
        $values_3 = [];
        foreach ($data->getSettingsDiffer() as $value_3) {
            $values_3[] = $value_3;
        }
        $dataArray['settings_differ'] = $values_3;
        foreach ($data->additionalPropertyEntries() as $key => $value_4) {
            if (preg_match('/.*/', (string) $key)) {
                $dataArray[$key] = $value_4;
            }
        }
        return $dataArray;
    }
    public function getSupportedTypes(?string $format = null): array
    {
        return [\Hearth\Generated\Admin\Model\AdminClusterStatus::class => false];
    }
}