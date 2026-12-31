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
class AdminWebhookDeliveryNormalizer implements DenormalizerInterface, NormalizerInterface, DenormalizerAwareInterface, NormalizerAwareInterface
{
    use DenormalizerAwareTrait;
    use NormalizerAwareTrait;
    use CheckArray;
    use ValidatorTrait;
    public function supportsDenormalization(mixed $data, string $type, ?string $format = null, array $context = []): bool
    {
        return $type === \Hearth\Generated\Admin\Model\AdminWebhookDelivery::class;
    }
    public function supportsNormalization(mixed $data, ?string $format = null, array $context = []): bool
    {
        return is_object($data) && get_class($data) === \Hearth\Generated\Admin\Model\AdminWebhookDelivery::class;
    }
    public function denormalize(mixed $data, string $type, ?string $format = null, array $context = []): mixed
    {
        $object = new \Hearth\Generated\Admin\Model\AdminWebhookDelivery();
        if (null === $data || false === \is_array($data)) {
            return $object;
        }
        if (isset($data['$ref']) && !isset($data['type']) && !isset($data['properties']) && !isset($data['allOf'])) {
            return new Reference($data['$ref'], $context['document-origin']);
        }
        if (isset($data['$recursiveRef'])) {
            return new Reference($data['$recursiveRef'], $context['document-origin']);
        }
        if (\array_key_exists('id', $data) && $data['id'] !== null) {
            $object->setId($data['id']);
            unset($data['id']);
        }
        elseif (\array_key_exists('id', $data) && $data['id'] === null) {
            $object->setId(null);
            unset($data['id']);
        }
        if (\array_key_exists('webhook_id', $data) && $data['webhook_id'] !== null) {
            $object->setWebhookId($data['webhook_id']);
            unset($data['webhook_id']);
        }
        elseif (\array_key_exists('webhook_id', $data) && $data['webhook_id'] === null) {
            $object->setWebhookId(null);
            unset($data['webhook_id']);
        }
        if (\array_key_exists('realm_id', $data) && $data['realm_id'] !== null) {
            $object->setRealmId($data['realm_id']);
            unset($data['realm_id']);
        }
        elseif (\array_key_exists('realm_id', $data) && $data['realm_id'] === null) {
            $object->setRealmId(null);
            unset($data['realm_id']);
        }
        if (\array_key_exists('event_id', $data) && $data['event_id'] !== null) {
            $object->setEventId($data['event_id']);
            unset($data['event_id']);
        }
        elseif (\array_key_exists('event_id', $data) && $data['event_id'] === null) {
            $object->setEventId(null);
            unset($data['event_id']);
        }
        if (\array_key_exists('attempt', $data) && $data['attempt'] !== null) {
            $object->setAttempt($data['attempt']);
            unset($data['attempt']);
        }
        elseif (\array_key_exists('attempt', $data) && $data['attempt'] === null) {
            $object->setAttempt(null);
            unset($data['attempt']);
        }
        if (\array_key_exists('status', $data) && $data['status'] !== null) {
            $object->setStatus($data['status']);
            unset($data['status']);
        }
        elseif (\array_key_exists('status', $data) && $data['status'] === null) {
            $object->setStatus(null);
            unset($data['status']);
        }
        if (\array_key_exists('response_status', $data) && $data['response_status'] !== null) {
            $object->setResponseStatus($data['response_status']);
            unset($data['response_status']);
        }
        elseif (\array_key_exists('response_status', $data) && $data['response_status'] === null) {
            $object->setResponseStatus(null);
            unset($data['response_status']);
        }
        if (\array_key_exists('error_message', $data) && $data['error_message'] !== null) {
            $object->setErrorMessage($data['error_message']);
            unset($data['error_message']);
        }
        elseif (\array_key_exists('error_message', $data) && $data['error_message'] === null) {
            $object->setErrorMessage(null);
            unset($data['error_message']);
        }
        if (\array_key_exists('attempted_at', $data) && $data['attempted_at'] !== null) {
            $object->setAttemptedAt($data['attempted_at']);
            unset($data['attempted_at']);
        }
        elseif (\array_key_exists('attempted_at', $data) && $data['attempted_at'] === null) {
            $object->setAttemptedAt(null);
            unset($data['attempted_at']);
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
        $dataArray['id'] = $data->getId();
        $dataArray['webhook_id'] = $data->getWebhookId();
        $dataArray['realm_id'] = $data->getRealmId();
        $dataArray['event_id'] = $data->getEventId();
        $dataArray['attempt'] = $data->getAttempt();
        $dataArray['status'] = $data->getStatus();
        if ($data->isInitialized('responseStatus') && null !== $data->getResponseStatus()) {
            $dataArray['response_status'] = $data->getResponseStatus();
        }
        if ($data->isInitialized('errorMessage') && null !== $data->getErrorMessage()) {
            $dataArray['error_message'] = $data->getErrorMessage();
        }
        $dataArray['attempted_at'] = $data->getAttemptedAt();
        foreach ($data->additionalPropertyEntries() as $key => $value) {
            if (preg_match('/.*/', (string) $key)) {
                $dataArray[$key] = $value;
            }
        }
        return $dataArray;
    }
    public function getSupportedTypes(?string $format = null): array
    {
        return [\Hearth\Generated\Admin\Model\AdminWebhookDelivery::class => false];
    }
}