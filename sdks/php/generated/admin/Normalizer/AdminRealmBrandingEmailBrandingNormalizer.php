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
class AdminRealmBrandingEmailBrandingNormalizer implements DenormalizerInterface, NormalizerInterface, DenormalizerAwareInterface, NormalizerAwareInterface
{
    use DenormalizerAwareTrait;
    use NormalizerAwareTrait;
    use CheckArray;
    use ValidatorTrait;
    public function supportsDenormalization(mixed $data, string $type, ?string $format = null, array $context = []): bool
    {
        return $type === \Hearth\Generated\Admin\Model\AdminRealmBrandingEmailBranding::class;
    }
    public function supportsNormalization(mixed $data, ?string $format = null, array $context = []): bool
    {
        return is_object($data) && get_class($data) === \Hearth\Generated\Admin\Model\AdminRealmBrandingEmailBranding::class;
    }
    public function denormalize(mixed $data, string $type, ?string $format = null, array $context = []): mixed
    {
        $object = new \Hearth\Generated\Admin\Model\AdminRealmBrandingEmailBranding();
        if (null === $data || false === \is_array($data)) {
            return $object;
        }
        if (isset($data['$ref']) && !isset($data['type']) && !isset($data['properties']) && !isset($data['allOf'])) {
            return new Reference($data['$ref'], $context['document-origin']);
        }
        if (isset($data['$recursiveRef'])) {
            return new Reference($data['$recursiveRef'], $context['document-origin']);
        }
        if (\array_key_exists('accent_color', $data) && $data['accent_color'] !== null) {
            $object->setAccentColor($data['accent_color']);
            unset($data['accent_color']);
        }
        elseif (\array_key_exists('accent_color', $data) && $data['accent_color'] === null) {
            $object->setAccentColor(null);
            unset($data['accent_color']);
        }
        if (\array_key_exists('support_email', $data) && $data['support_email'] !== null) {
            $object->setSupportEmail($data['support_email']);
            unset($data['support_email']);
        }
        elseif (\array_key_exists('support_email', $data) && $data['support_email'] === null) {
            $object->setSupportEmail(null);
            unset($data['support_email']);
        }
        if (\array_key_exists('custom_footer_text', $data) && $data['custom_footer_text'] !== null) {
            $object->setCustomFooterText($data['custom_footer_text']);
            unset($data['custom_footer_text']);
        }
        elseif (\array_key_exists('custom_footer_text', $data) && $data['custom_footer_text'] === null) {
            $object->setCustomFooterText(null);
            unset($data['custom_footer_text']);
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
        if ($data->isInitialized('accentColor') && null !== $data->getAccentColor()) {
            $dataArray['accent_color'] = $data->getAccentColor();
        }
        if ($data->isInitialized('supportEmail') && null !== $data->getSupportEmail()) {
            $dataArray['support_email'] = $data->getSupportEmail();
        }
        if ($data->isInitialized('customFooterText') && null !== $data->getCustomFooterText()) {
            $dataArray['custom_footer_text'] = $data->getCustomFooterText();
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
        return [\Hearth\Generated\Admin\Model\AdminRealmBrandingEmailBranding::class => false];
    }
}