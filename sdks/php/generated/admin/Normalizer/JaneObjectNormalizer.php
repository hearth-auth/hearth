<?php

namespace Hearth\Generated\Admin\Normalizer;

use Hearth\Generated\Admin\Runtime\Normalizer\CheckArray;
use Hearth\Generated\Admin\Runtime\Normalizer\ValidatorTrait;
use Symfony\Component\Serializer\Normalizer\DenormalizerAwareInterface;
use Symfony\Component\Serializer\Normalizer\DenormalizerAwareTrait;
use Symfony\Component\Serializer\Normalizer\DenormalizerInterface;
use Symfony\Component\Serializer\Normalizer\NormalizerAwareInterface;
use Symfony\Component\Serializer\Normalizer\NormalizerAwareTrait;
use Symfony\Component\Serializer\Normalizer\NormalizerInterface;
class JaneObjectNormalizer implements DenormalizerInterface, NormalizerInterface, DenormalizerAwareInterface, NormalizerAwareInterface
{
    use DenormalizerAwareTrait;
    use NormalizerAwareTrait;
    use CheckArray;
    use ValidatorTrait;
    protected $normalizers = [
        
        \Hearth\Generated\Admin\Model\AdminAddAdditionalRoleRequest::class => \Hearth\Generated\Admin\Normalizer\AdminAddAdditionalRoleRequestNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminAddGroupMemberRequest::class => \Hearth\Generated\Admin\Normalizer\AdminAddGroupMemberRequestNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminAddOrganizationMemberRequest::class => \Hearth\Generated\Admin\Normalizer\AdminAddOrganizationMemberRequestNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminAssignRoleRequest::class => \Hearth\Generated\Admin\Normalizer\AdminAssignRoleRequestNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminAssignmentScope::class => \Hearth\Generated\Admin\Normalizer\AdminAssignmentScopeNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminAuditEvent::class => \Hearth\Generated\Admin\Normalizer\AdminAuditEventNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminAuditEventList::class => \Hearth\Generated\Admin\Normalizer\AdminAuditEventListNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminBulkUserResult::class => \Hearth\Generated\Admin\Normalizer\AdminBulkUserResultNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminBulkUsersAnswer::class => \Hearth\Generated\Admin\Normalizer\AdminBulkUsersAnswerNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminBulkUsersRequest::class => \Hearth\Generated\Admin\Normalizer\AdminBulkUsersRequestNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminClusterAddMemberRequest::class => \Hearth\Generated\Admin\Normalizer\AdminClusterAddMemberRequestNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminClusterError::class => \Hearth\Generated\Admin\Normalizer\AdminClusterErrorNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminClusterMember::class => \Hearth\Generated\Admin\Normalizer\AdminClusterMemberNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminClusterMembers::class => \Hearth\Generated\Admin\Normalizer\AdminClusterMembersNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminClusterReplaceMemberRequest::class => \Hearth\Generated\Admin\Normalizer\AdminClusterReplaceMemberRequestNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminClusterStatus::class => \Hearth\Generated\Admin\Normalizer\AdminClusterStatusNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminClusterStatusPeersItem::class => \Hearth\Generated\Admin\Normalizer\AdminClusterStatusPeersItemNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminCreateGroupRequest::class => \Hearth\Generated\Admin\Normalizer\AdminCreateGroupRequestNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminCreateOrganizationInvitationRequest::class => \Hearth\Generated\Admin\Normalizer\AdminCreateOrganizationInvitationRequestNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminCreateOrganizationRequest::class => \Hearth\Generated\Admin\Normalizer\AdminCreateOrganizationRequestNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminCreateRoleRequest::class => \Hearth\Generated\Admin\Normalizer\AdminCreateRoleRequestNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminCreateWebhookRequest::class => \Hearth\Generated\Admin\Normalizer\AdminCreateWebhookRequestNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminEmailTemplate::class => \Hearth\Generated\Admin\Normalizer\AdminEmailTemplateNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminEmailTemplateDefault::class => \Hearth\Generated\Admin\Normalizer\AdminEmailTemplateDefaultNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminGroup::class => \Hearth\Generated\Admin\Normalizer\AdminGroupNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminGroupMemberPage::class => \Hearth\Generated\Admin\Normalizer\AdminGroupMemberPageNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminGroupMembership::class => \Hearth\Generated\Admin\Normalizer\AdminGroupMembershipNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminGroupPage::class => \Hearth\Generated\Admin\Normalizer\AdminGroupPageNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminImportUserEntry::class => \Hearth\Generated\Admin\Normalizer\AdminImportUserEntryNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminImportUsersAnswer::class => \Hearth\Generated\Admin\Normalizer\AdminImportUsersAnswerNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminImportUsersAnswerResultsItem::class => \Hearth\Generated\Admin\Normalizer\AdminImportUsersAnswerResultsItemNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminImportUsersRequest::class => \Hearth\Generated\Admin\Normalizer\AdminImportUsersRequestNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminOrganization::class => \Hearth\Generated\Admin\Normalizer\AdminOrganizationNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminOrganizationInvitation::class => \Hearth\Generated\Admin\Normalizer\AdminOrganizationInvitationNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminOrganizationInvitationPage::class => \Hearth\Generated\Admin\Normalizer\AdminOrganizationInvitationPageNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminOrganizationMember::class => \Hearth\Generated\Admin\Normalizer\AdminOrganizationMemberNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminOrganizationMemberPage::class => \Hearth\Generated\Admin\Normalizer\AdminOrganizationMemberPageNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminOrganizationPage::class => \Hearth\Generated\Admin\Normalizer\AdminOrganizationPageNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminRealmBranding::class => \Hearth\Generated\Admin\Normalizer\AdminRealmBrandingNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminRealmBrandingEmailBranding::class => \Hearth\Generated\Admin\Normalizer\AdminRealmBrandingEmailBrandingNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminRestoreAnswer::class => \Hearth\Generated\Admin\Normalizer\AdminRestoreAnswerNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminRestoreAnswerCountsItemItem::class => \Hearth\Generated\Admin\Normalizer\AdminRestoreAnswerCountsItemItemNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminRestoreAnswerReturnedItem::class => \Hearth\Generated\Admin\Normalizer\AdminRestoreAnswerReturnedItemNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminRestoreAnswerErrorsItem::class => \Hearth\Generated\Admin\Normalizer\AdminRestoreAnswerErrorsItemNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminRestoreAnswerErrorsNotListedItem::class => \Hearth\Generated\Admin\Normalizer\AdminRestoreAnswerErrorsNotListedItemNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminRole::class => \Hearth\Generated\Admin\Normalizer\AdminRoleNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminRoleAssignment::class => \Hearth\Generated\Admin\Normalizer\AdminRoleAssignmentNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminRoleAssignmentList::class => \Hearth\Generated\Admin\Normalizer\AdminRoleAssignmentListNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminRoleMemberPage::class => \Hearth\Generated\Admin\Normalizer\AdminRoleMemberPageNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminRoleMemberPageItemsItem::class => \Hearth\Generated\Admin\Normalizer\AdminRoleMemberPageItemsItemNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminRoleNameList::class => \Hearth\Generated\Admin\Normalizer\AdminRoleNameListNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminRolePage::class => \Hearth\Generated\Admin\Normalizer\AdminRolePageNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminSession::class => \Hearth\Generated\Admin\Normalizer\AdminSessionNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminSessionPage::class => \Hearth\Generated\Admin\Normalizer\AdminSessionPageNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminSubject::class => \Hearth\Generated\Admin\Normalizer\AdminSubjectNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminUpdateGroupRequest::class => \Hearth\Generated\Admin\Normalizer\AdminUpdateGroupRequestNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminUpdateOrganizationMemberRequest::class => \Hearth\Generated\Admin\Normalizer\AdminUpdateOrganizationMemberRequestNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminUpdateOrganizationRequest::class => \Hearth\Generated\Admin\Normalizer\AdminUpdateOrganizationRequestNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminUpdateRoleRequest::class => \Hearth\Generated\Admin\Normalizer\AdminUpdateRoleRequestNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminUpdateWebhookRequest::class => \Hearth\Generated\Admin\Normalizer\AdminUpdateWebhookRequestNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminUserExport::class => \Hearth\Generated\Admin\Normalizer\AdminUserExportNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminUserPermission::class => \Hearth\Generated\Admin\Normalizer\AdminUserPermissionNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminUserPermissionList::class => \Hearth\Generated\Admin\Normalizer\AdminUserPermissionListNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminWebhook::class => \Hearth\Generated\Admin\Normalizer\AdminWebhookNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminWebhookDelivery::class => \Hearth\Generated\Admin\Normalizer\AdminWebhookDeliveryNormalizer::class,
        
        \Hearth\Generated\Admin\Model\CreateCrossRealmPolicyRequest::class => \Hearth\Generated\Admin\Normalizer\CreateCrossRealmPolicyRequestNormalizer::class,
        
        \Hearth\Generated\Admin\Model\CrossRealmPolicy::class => \Hearth\Generated\Admin\Normalizer\CrossRealmPolicyNormalizer::class,
        
        \Hearth\Generated\Admin\Model\CrossRealmPolicyList::class => \Hearth\Generated\Admin\Normalizer\CrossRealmPolicyListNormalizer::class,
        
        \Hearth\Generated\Admin\Model\RpcStatus::class => \Hearth\Generated\Admin\Normalizer\RpcStatusNormalizer::class,
        
        \Hearth\Generated\Admin\Model\V1ConsentEntry::class => \Hearth\Generated\Admin\Normalizer\V1ConsentEntryNormalizer::class,
        
        \Hearth\Generated\Admin\Model\V1CreateUserRequest::class => \Hearth\Generated\Admin\Normalizer\V1CreateUserRequestNormalizer::class,
        
        \Hearth\Generated\Admin\Model\V1ListUserConsentsResponse::class => \Hearth\Generated\Admin\Normalizer\V1ListUserConsentsResponseNormalizer::class,
        
        \Hearth\Generated\Admin\Model\V1OAuthClient::class => \Hearth\Generated\Admin\Normalizer\V1OAuthClientNormalizer::class,
        
        \Hearth\Generated\Admin\Model\V1OAuthClientPage::class => \Hearth\Generated\Admin\Normalizer\V1OAuthClientPageNormalizer::class,
        
        \Hearth\Generated\Admin\Model\V1Realm::class => \Hearth\Generated\Admin\Normalizer\V1RealmNormalizer::class,
        
        \Hearth\Generated\Admin\Model\V1RealmConfig::class => \Hearth\Generated\Admin\Normalizer\V1RealmConfigNormalizer::class,
        
        \Hearth\Generated\Admin\Model\V1RealmPage::class => \Hearth\Generated\Admin\Normalizer\V1RealmPageNormalizer::class,
        
        \Hearth\Generated\Admin\Model\V1RegisterClientRequest::class => \Hearth\Generated\Admin\Normalizer\V1RegisterClientRequestNormalizer::class,
        
        \Hearth\Generated\Admin\Model\V1ResolveEffectivePermissionsResponse::class => \Hearth\Generated\Admin\Normalizer\V1ResolveEffectivePermissionsResponseNormalizer::class,
        
        \Hearth\Generated\Admin\Model\V1SendPasswordEmailResponse::class => \Hearth\Generated\Admin\Normalizer\V1SendPasswordEmailResponseNormalizer::class,
        
        \Hearth\Generated\Admin\Model\V1UpdateClientRequest::class => \Hearth\Generated\Admin\Normalizer\V1UpdateClientRequestNormalizer::class,
        
        \Hearth\Generated\Admin\Model\V1UpdateUserRequest::class => \Hearth\Generated\Admin\Normalizer\V1UpdateUserRequestNormalizer::class,
        
        \Hearth\Generated\Admin\Model\V1User::class => \Hearth\Generated\Admin\Normalizer\V1UserNormalizer::class,
        
        \Hearth\Generated\Admin\Model\V1UserPage::class => \Hearth\Generated\Admin\Normalizer\V1UserPageNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminAuditVerifyPostResponse200::class => \Hearth\Generated\Admin\Normalizer\AdminAuditVerifyPostResponse200Normalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminBackupRestorePostBody::class => \Hearth\Generated\Admin\Normalizer\AdminBackupRestorePostBodyNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminBootstrapPostResponse200::class => \Hearth\Generated\Admin\Normalizer\AdminBootstrapPostResponse200Normalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminClusterBootstrapPostResponse200::class => \Hearth\Generated\Admin\Normalizer\AdminClusterBootstrapPostResponse200Normalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminClusterTransferLeadershipPostBody::class => \Hearth\Generated\Admin\Normalizer\AdminClusterTransferLeadershipPostBodyNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminClusterTransferLeadershipPostResponse200::class => \Hearth\Generated\Admin\Normalizer\AdminClusterTransferLeadershipPostResponse200Normalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminPermissionsGetResponse200::class => \Hearth\Generated\Admin\Normalizer\AdminPermissionsGetResponse200Normalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminPermissionsGetResponse200ItemsItem::class => \Hearth\Generated\Admin\Normalizer\AdminPermissionsGetResponse200ItemsItemNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminRealmsIdMoveUsersPostBody::class => \Hearth\Generated\Admin\Normalizer\AdminRealmsIdMoveUsersPostBodyNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminRealmsIdMoveUsersPostResponse200::class => \Hearth\Generated\Admin\Normalizer\AdminRealmsIdMoveUsersPostResponse200Normalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminRealmsIdReplaceSamlKeyPostResponse200::class => \Hearth\Generated\Admin\Normalizer\AdminRealmsIdReplaceSamlKeyPostResponse200Normalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminRealmsIdRotateSigningKeyPostResponse200::class => \Hearth\Generated\Admin\Normalizer\AdminRealmsIdRotateSigningKeyPostResponse200Normalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminRealmsRealmIdUsersUserIdRequiredActionsPatchBody::class => \Hearth\Generated\Admin\Normalizer\AdminRealmsRealmIdUsersUserIdRequiredActionsPatchBodyNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminUsersIdPermissionsPostBody::class => \Hearth\Generated\Admin\Normalizer\AdminUsersIdPermissionsPostBodyNormalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminWebhooksGetResponse200::class => \Hearth\Generated\Admin\Normalizer\AdminWebhooksGetResponse200Normalizer::class,
        
        \Hearth\Generated\Admin\Model\AdminWebhooksIdDeliveriesGetResponse200::class => \Hearth\Generated\Admin\Normalizer\AdminWebhooksIdDeliveriesGetResponse200Normalizer::class,
        
        \Jane\Component\JsonSchemaRuntime\Reference::class => \Hearth\Generated\Admin\Runtime\Normalizer\ReferenceNormalizer::class,
    ], $normalizersCache = [];
    public function supportsDenormalization(mixed $data, string $type, ?string $format = null, array $context = []): bool
    {
        return array_key_exists($type, $this->normalizers);
    }
    public function supportsNormalization(mixed $data, ?string $format = null, array $context = []): bool
    {
        return is_object($data) && array_key_exists(get_class($data), $this->normalizers);
    }
    public function normalize(mixed $data, ?string $format = null, array $context = []): array|string|int|float|bool|\ArrayObject|null
    {
        $normalizerClass = $this->normalizers[get_class($data)];
        $normalizer = $this->getNormalizer($normalizerClass);
        return $normalizer->normalize($data, $format, $context);
    }
    public function denormalize(mixed $data, string $type, ?string $format = null, array $context = []): mixed
    {
        $denormalizerClass = $this->normalizers[$type];
        $denormalizer = $this->getNormalizer($denormalizerClass);
        return $denormalizer->denormalize($data, $type, $format, $context);
    }
    private function getNormalizer(string $normalizerClass)
    {
        return $this->normalizersCache[$normalizerClass] ?? $this->initNormalizer($normalizerClass);
    }
    private function initNormalizer(string $normalizerClass)
    {
        $normalizer = new $normalizerClass();
        $normalizer->setNormalizer($this->normalizer);
        $normalizer->setDenormalizer($this->denormalizer);
        $this->normalizersCache[$normalizerClass] = $normalizer;
        return $normalizer;
    }
    public function getSupportedTypes(?string $format = null): array
    {
        return array_combine(array_keys($this->normalizers), array_fill(0, count($this->normalizers), false));
    }
}