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
class AdminClusterMembersNormalizer implements DenormalizerInterface, NormalizerInterface, DenormalizerAwareInterface, NormalizerAwareInterface
{
    use DenormalizerAwareTrait;
    use NormalizerAwareTrait;
    use CheckArray;
    use ValidatorTrait;
    public function supportsDenormalization(mixed $data, string $type, ?string $format = null, array $context = []): bool
    {
        return $type === \Hearth\Generated\Admin\Model\AdminClusterMembers::class;
    }
    public function supportsNormalization(mixed $data, ?string $format = null, array $context = []): bool
    {
        return is_object($data) && get_class($data) === \Hearth\Generated\Admin\Model\AdminClusterMembers::class;
    }
    public function denormalize(mixed $data, string $type, ?string $format = null, array $context = []): mixed
    {
        $object = new \Hearth\Generated\Admin\Model\AdminClusterMembers();
        if (null === $data || false === \is_array($data)) {
            return $object;
        }
        if (isset($data['$ref']) && !isset($data['type']) && !isset($data['properties']) && !isset($data['allOf'])) {
            return new Reference($data['$ref'], $context['document-origin']);
        }
        if (isset($data['$recursiveRef'])) {
            return new Reference($data['$recursiveRef'], $context['document-origin']);
        }
        if (\array_key_exists('joint', $data) && \is_int($data['joint'])) {
            $data['joint'] = (bool) $data['joint'];
        }
        if (\array_key_exists('peers_drift', $data) && \is_int($data['peers_drift'])) {
            $data['peers_drift'] = (bool) $data['peers_drift'];
        }
        if (\array_key_exists('leader_id', $data) && $data['leader_id'] !== null) {
            $object->setLeaderId($data['leader_id']);
        }
        elseif (\array_key_exists('leader_id', $data) && $data['leader_id'] === null) {
            $object->setLeaderId(null);
        }
        if (\array_key_exists('voters', $data) && $data['voters'] !== null) {
            $values = [];
            foreach ($data['voters'] as $value) {
                $values[] = $this->denormalizer->denormalize($value, \Hearth\Generated\Admin\Model\AdminClusterMember::class, 'json', $context);
            }
            $object->setVoters($values);
        }
        elseif (\array_key_exists('voters', $data) && $data['voters'] === null) {
            $object->setVoters(null);
        }
        if (\array_key_exists('learners', $data) && $data['learners'] !== null) {
            $values_1 = [];
            foreach ($data['learners'] as $value_1) {
                $values_1[] = $this->denormalizer->denormalize($value_1, \Hearth\Generated\Admin\Model\AdminClusterMember::class, 'json', $context);
            }
            $object->setLearners($values_1);
        }
        elseif (\array_key_exists('learners', $data) && $data['learners'] === null) {
            $object->setLearners(null);
        }
        if (\array_key_exists('joint', $data) && $data['joint'] !== null) {
            $object->setJoint($data['joint']);
        }
        elseif (\array_key_exists('joint', $data) && $data['joint'] === null) {
            $object->setJoint(null);
        }
        if (\array_key_exists('voter_sets', $data) && $data['voter_sets'] !== null) {
            $values_2 = [];
            foreach ($data['voter_sets'] as $value_2) {
                $values_3 = [];
                foreach ($value_2 as $value_3) {
                    $values_3[] = $value_3;
                }
                $values_2[] = $values_3;
            }
            $object->setVoterSets($values_2);
        }
        elseif (\array_key_exists('voter_sets', $data) && $data['voter_sets'] === null) {
            $object->setVoterSets(null);
        }
        if (\array_key_exists('retired', $data) && $data['retired'] !== null) {
            $values_4 = [];
            foreach ($data['retired'] as $value_4) {
                $values_4[] = $value_4;
            }
            $object->setRetired($values_4);
        }
        elseif (\array_key_exists('retired', $data) && $data['retired'] === null) {
            $object->setRetired(null);
        }
        if (\array_key_exists('peers_drift', $data) && $data['peers_drift'] !== null) {
            $object->setPeersDrift($data['peers_drift']);
        }
        elseif (\array_key_exists('peers_drift', $data) && $data['peers_drift'] === null) {
            $object->setPeersDrift(null);
        }
        return $object;
    }
    public function normalize(mixed $data, ?string $format = null, array $context = []): array|string|int|float|bool|\ArrayObject|null
    {
        $dataArray = [];
        $dataArray['leader_id'] = $data->getLeaderId();
        $values = [];
        foreach ($data->getVoters() as $value) {
            $values[] = $value === null ? null : new \Hearth\Generated\Admin\Runtime\JsonObject($this->normalizer->normalize($value, 'json', $context));
        }
        $dataArray['voters'] = $values;
        $values_1 = [];
        foreach ($data->getLearners() as $value_1) {
            $values_1[] = $value_1 === null ? null : new \Hearth\Generated\Admin\Runtime\JsonObject($this->normalizer->normalize($value_1, 'json', $context));
        }
        $dataArray['learners'] = $values_1;
        $dataArray['joint'] = $data->getJoint();
        $values_2 = [];
        foreach ($data->getVoterSets() as $value_2) {
            $values_3 = [];
            foreach ($value_2 as $value_3) {
                $values_3[] = $value_3;
            }
            $values_2[] = $values_3;
        }
        $dataArray['voter_sets'] = $values_2;
        $values_4 = [];
        foreach ($data->getRetired() as $value_4) {
            $values_4[] = $value_4;
        }
        $dataArray['retired'] = $values_4;
        $dataArray['peers_drift'] = $data->getPeersDrift();
        return $dataArray;
    }
    public function getSupportedTypes(?string $format = null): array
    {
        return [\Hearth\Generated\Admin\Model\AdminClusterMembers::class => false];
    }
}