<?php

namespace Hearth\Generated\Admin;

class Client extends \Hearth\Generated\Admin\Runtime\Client\Client
{
    /**
     * @param array{
     *    "cursor"?: string,
     *    "limit"?: int,
     * } $queryParameters
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\V1OAuthClientPage|\Hearth\Generated\Admin\Model\RpcStatus : \Psr\Http\Message\ResponseInterface)
     */
    public function applicationAdminServiceListApplications(array $queryParameters = [], string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\ApplicationAdminServiceListApplications($queryParameters), $fetch);
    }
    /**
     * @param null|\Hearth\Generated\Admin\Model\V1RegisterClientRequest $requestBody
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\V1OAuthClient|\Hearth\Generated\Admin\Model\RpcStatus : \Psr\Http\Message\ResponseInterface)
     */
    public function applicationAdminServiceCreateApplication(?\Hearth\Generated\Admin\Model\V1RegisterClientRequest $requestBody = null, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\ApplicationAdminServiceCreateApplication($requestBody), $fetch);
    }
    /**
     * @param string $clientId
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\RpcStatus : \Psr\Http\Message\ResponseInterface)
     */
    public function applicationAdminServiceDeleteApplication(string $clientId, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\ApplicationAdminServiceDeleteApplication($clientId), $fetch);
    }
    /**
     * @param string $clientId
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\V1OAuthClient|\Hearth\Generated\Admin\Model\RpcStatus : \Psr\Http\Message\ResponseInterface)
     */
    public function applicationAdminServiceGetApplication(string $clientId, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\ApplicationAdminServiceGetApplication($clientId), $fetch);
    }
    /**
     * @param string $clientId
     * @param null|\Hearth\Generated\Admin\Model\V1UpdateClientRequest $requestBody
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\V1OAuthClient|\Hearth\Generated\Admin\Model\RpcStatus : \Psr\Http\Message\ResponseInterface)
     */
    public function applicationAdminServiceUpdateApplication(string $clientId, ?\Hearth\Generated\Admin\Model\V1UpdateClientRequest $requestBody = null, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\ApplicationAdminServiceUpdateApplication($clientId, $requestBody), $fetch);
    }
    /**
     * @param string $clientId
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\V1OAuthClient|\Hearth\Generated\Admin\Model\RpcStatus : \Psr\Http\Message\ResponseInterface)
     */
    public function applicationAdminServiceRegenerateApplicationSecret(string $clientId, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\ApplicationAdminServiceRegenerateApplicationSecret($clientId), $fetch);
    }
    /**
     * @param string $id
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     *
     * @return ($fetch is 'object' ? null : \Psr\Http\Message\ResponseInterface)
     */
    public function adminUnassignRole(string $id, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminUnassignRole($id), $fetch);
    }
    /**
     * Requires `hearth.realm.admin`. Newest first.
     * @param array{
     *    "actor"?: string,
     *    "action"?: string, //An audit action name, e.g. `UserCreated`.
     *    "start_time"?: int, //Microseconds since the Unix epoch.
     *    "end_time"?: int, //Microseconds since the Unix epoch.
     *    "limit"?: int, //Default 50, at most 200.
     * } $queryParameters
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminListAuditEventsBadRequestException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminAuditEventList : \Psr\Http\Message\ResponseInterface)
     */
    public function adminListAuditEvents(array $queryParameters = [], string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminListAuditEvents($queryParameters), $fetch);
    }
    /**
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminAuditVerifyPostResponse200 : \Psr\Http\Message\ResponseInterface)
     */
    public function adminVerifyAudit(string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminVerifyAudit(), $fetch);
    }
    /**
     * An administrator of a realm gets that realm. An administrator of the system realm gets the realm that `realm` names, or every realm without it.
     * @param array{
     *    "realm"?: string, //The name of the realm
     *    "include_audit"?: bool, //Put the audit log in the archive
     * } $queryParameters
     * @param array $accept Accept content header application/octet-stream|application/json
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminBackupCreateForbiddenException
     * @throws \Hearth\Generated\Admin\Exception\AdminBackupCreateNotFoundException
     * @throws \Hearth\Generated\Admin\Exception\AdminBackupCreateTooManyRequestsException
     * @throws \Hearth\Generated\Admin\Exception\AdminBackupCreateServiceUnavailableException
     *
     * @return ($fetch is 'object' ? null : \Psr\Http\Message\ResponseInterface)
     */
    public function adminBackupCreate(array $queryParameters = [], string $fetch = self::FETCH_OBJECT, array $accept = [])
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminBackupCreate($queryParameters, $accept), $fetch);
    }
    /**
     * The archive must carry a signature that `security.backup.verify_key` in hearth.yaml verifies; a server with `--dev` also takes one without it. An administrator of a realm restores only that realm.
     * @param null|\Hearth\Generated\Admin\Model\AdminBackupRestorePostBody $requestBody
     * @param array{
     *    "mode"?: string, //`skip` keeps each record that exists, and `merge` does the same. `overwrite` restores only a realm that does not exist.
     *    "realm"?: string, //Restore only the realm with this name
     *    "dry_run"?: bool, //Report what the restore would do and change nothing
     * } $queryParameters
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminBackupRestoreBadRequestException
     * @throws \Hearth\Generated\Admin\Exception\AdminBackupRestoreForbiddenException
     * @throws \Hearth\Generated\Admin\Exception\AdminBackupRestoreNotFoundException
     * @throws \Hearth\Generated\Admin\Exception\AdminBackupRestoreConflictException
     * @throws \Hearth\Generated\Admin\Exception\AdminBackupRestoreRequestEntityTooLargeException
     * @throws \Hearth\Generated\Admin\Exception\AdminBackupRestoreTooManyRequestsException
     * @throws \Hearth\Generated\Admin\Exception\AdminBackupRestoreServiceUnavailableException
     * @throws \Hearth\Generated\Admin\Exception\AdminBackupRestoreInsufficientStorageException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminRestoreAnswer : \Psr\Http\Message\ResponseInterface)
     */
    public function adminBackupRestore(?\Hearth\Generated\Admin\Model\AdminBackupRestorePostBody $requestBody = null, array $queryParameters = [], string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminBackupRestore($requestBody, $queryParameters), $fetch);
    }
    /**
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminBootstrapNotFoundException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminBootstrapPostResponse200 : \Psr\Http\Message\ResponseInterface)
     */
    public function adminBootstrap(string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminBootstrap(), $fetch);
    }
    /**
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterBootstrapConflictException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterBootstrapServiceUnavailableException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminClusterBootstrapPostResponse200 : \Psr\Http\Message\ResponseInterface)
     */
    public function adminClusterBootstrap(string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminClusterBootstrap(), $fetch);
    }
    /**
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterListMembersForbiddenException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterListMembersServiceUnavailableException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminClusterMembers : \Psr\Http\Message\ResponseInterface)
     */
    public function adminClusterListMembers(string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminClusterListMembers(), $fetch);
    }
    /**
     * Adds the node as a learner. Answers once the entry that adds it commits; the learner then catches up. Start the node with `cluster.join_existing: true` first. An add of a member at the same address answers the same.
     * @param null|\Hearth\Generated\Admin\Model\AdminClusterAddMemberRequest $requestBody
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterAddMemberBadRequestException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterAddMemberForbiddenException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterAddMemberRequestEntityTooLargeException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterAddMemberConflictException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterAddMemberServiceUnavailableException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminClusterMember : \Psr\Http\Message\ResponseInterface)
     */
    public function adminClusterAddMember(?\Hearth\Generated\Admin\Model\AdminClusterAddMemberRequest $requestBody = null, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminClusterAddMember($requestBody), $fetch);
    }
    /**
     * Removes the voter or learner and retires its node ID for the life of the cluster. Answers once the change commits. A retired ID answers the same. To remove the leader, step it down first.
     * @param int $nodeId
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterRemoveMemberBadRequestException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterRemoveMemberForbiddenException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterRemoveMemberConflictException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterRemoveMemberServiceUnavailableException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminClusterMembers : \Psr\Http\Message\ResponseInterface)
     */
    public function adminClusterRemoveMember(int $nodeId, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminClusterRemoveMember($nodeId), $fetch);
    }
    /**
     * Makes the caught-up learner a voter. Answers once the new voter set commits. A voter answers the same.
     * @param int $nodeId
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterPromoteMemberBadRequestException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterPromoteMemberForbiddenException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterPromoteMemberConflictException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterPromoteMemberServiceUnavailableException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminClusterMembers : \Psr\Http\Message\ResponseInterface)
     */
    public function adminClusterPromoteMember(int $nodeId, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminClusterPromoteMember($nodeId), $fetch);
    }
    /**
     * Replaces the voter `node_id` by the caught-up learner `new_node_id` in one joint change and retires `node_id`. Answers once the new voter set commits. Once `node_id` is retired and gone and `new_node_id` is a voter, answers the same.
     * @param int $nodeId
     * @param null|\Hearth\Generated\Admin\Model\AdminClusterReplaceMemberRequest $requestBody
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterReplaceMemberBadRequestException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterReplaceMemberForbiddenException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterReplaceMemberRequestEntityTooLargeException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterReplaceMemberConflictException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterReplaceMemberServiceUnavailableException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminClusterMembers : \Psr\Http\Message\ResponseInterface)
     */
    public function adminClusterReplaceMember(int $nodeId, ?\Hearth\Generated\Admin\Model\AdminClusterReplaceMemberRequest $requestBody = null, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminClusterReplaceMember($nodeId, $requestBody), $fetch);
    }
    /**
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterStatusServiceUnavailableException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminClusterStatus : \Psr\Http\Message\ResponseInterface)
     */
    public function adminClusterStatus(string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminClusterStatus(), $fetch);
    }
    /**
     * Steps this node down so another voter wins the next election. This is not a targeted transfer: the pinned Raft library cannot choose the winner, so a body naming target_node_id is refused with 422, and a body with any other field is refused with 400.
     * @param null|\Hearth\Generated\Admin\Model\AdminClusterTransferLeadershipPostBody $requestBody
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterTransferLeadershipBadRequestException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterTransferLeadershipConflictException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterTransferLeadershipUnprocessableEntityException
     * @throws \Hearth\Generated\Admin\Exception\AdminClusterTransferLeadershipServiceUnavailableException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminClusterTransferLeadershipPostResponse200 : \Psr\Http\Message\ResponseInterface)
     */
    public function adminClusterTransferLeadership(?\Hearth\Generated\Admin\Model\AdminClusterTransferLeadershipPostBody $requestBody = null, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminClusterTransferLeadership($requestBody), $fetch);
    }
    /**
     * `cursor` is a decimal offset; follow `next_cursor` until it is null.
     * @param array{
     *    "cursor"?: string,
     *    "limit"?: int,
     * } $queryParameters
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminGroupPage : \Psr\Http\Message\ResponseInterface)
     */
    public function adminListGroups(array $queryParameters = [], string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminListGroups($queryParameters), $fetch);
    }
    /**
     * @param null|\Hearth\Generated\Admin\Model\AdminCreateGroupRequest $requestBody
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminCreateGroupConflictException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminGroup : \Psr\Http\Message\ResponseInterface)
     */
    public function adminCreateGroup(?\Hearth\Generated\Admin\Model\AdminCreateGroupRequest $requestBody = null, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminCreateGroup($requestBody), $fetch);
    }
    /**
     * @param string $id
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminDeleteGroupNotFoundException
     *
     * @return ($fetch is 'object' ? null : \Psr\Http\Message\ResponseInterface)
     */
    public function adminDeleteGroup(string $id, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminDeleteGroup($id), $fetch);
    }
    /**
     * @param string $id
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminGetGroupNotFoundException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminGroup : \Psr\Http\Message\ResponseInterface)
     */
    public function adminGetGroup(string $id, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminGetGroup($id), $fetch);
    }
    /**
     * Absent fields are unchanged; `description` null clears it.
     * @param string $id
     * @param null|\Hearth\Generated\Admin\Model\AdminUpdateGroupRequest $requestBody
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminUpdateGroupNotFoundException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminGroup : \Psr\Http\Message\ResponseInterface)
     */
    public function adminUpdateGroup(string $id, ?\Hearth\Generated\Admin\Model\AdminUpdateGroupRequest $requestBody = null, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminUpdateGroup($id, $requestBody), $fetch);
    }
    /**
     * @param string $id
     * @param array{
     *    "cursor"?: string,
     *    "limit"?: int,
     * } $queryParameters
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminListGroupMembersNotFoundException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminGroupMemberPage : \Psr\Http\Message\ResponseInterface)
     */
    public function adminListGroupMembers(string $id, array $queryParameters = [], string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminListGroupMembers($id, $queryParameters), $fetch);
    }
    /**
     * @param string $id
     * @param null|\Hearth\Generated\Admin\Model\AdminAddGroupMemberRequest $requestBody
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminAddGroupMemberBadRequestException
     * @throws \Hearth\Generated\Admin\Exception\AdminAddGroupMemberForbiddenException
     * @throws \Hearth\Generated\Admin\Exception\AdminAddGroupMemberNotFoundException
     * @throws \Hearth\Generated\Admin\Exception\AdminAddGroupMemberRequestEntityTooLargeException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminGroupMembership : \Psr\Http\Message\ResponseInterface)
     */
    public function adminAddGroupMember(string $id, ?\Hearth\Generated\Admin\Model\AdminAddGroupMemberRequest $requestBody = null, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminAddGroupMember($id, $requestBody), $fetch);
    }
    /**
     * @param string $id
     * @param string $memberId
     * @param array{
     *    "type"?: string, //Member kind; defaults to `user`.
     * } $queryParameters
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminRemoveGroupMemberBadRequestException
     *
     * @return ($fetch is 'object' ? null : \Psr\Http\Message\ResponseInterface)
     */
    public function adminRemoveGroupMember(string $id, string $memberId, array $queryParameters = [], string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminRemoveGroupMember($id, $memberId, $queryParameters), $fetch);
    }
    /**
     * Same ceiling and org-existence rules as `POST /admin/users/{id}/roles`. Unassign with `DELETE /admin/assignments/{id}`.
     * @param string $id
     * @param null|\Hearth\Generated\Admin\Model\AdminAssignRoleRequest $requestBody
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminAssignGroupRoleForbiddenException
     * @throws \Hearth\Generated\Admin\Exception\AdminAssignGroupRoleNotFoundException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminRoleAssignment : \Psr\Http\Message\ResponseInterface)
     */
    public function adminAssignGroupRole(string $id, ?\Hearth\Generated\Admin\Model\AdminAssignRoleRequest $requestBody = null, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminAssignGroupRole($id, $requestBody), $fetch);
    }
    /**
     * Requires `hearth.realm.admin`. `cursor` is a decimal offset; follow `next_cursor` until it is null.
     * @param array{
     *    "cursor"?: string,
     *    "limit"?: int,
     * } $queryParameters
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminOrganizationPage : \Psr\Http\Message\ResponseInterface)
     */
    public function adminListOrganizations(array $queryParameters = [], string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminListOrganizations($queryParameters), $fetch);
    }
    /**
     * Requires `hearth.realm.admin`. Body: `{slug, display_name, member_limit?, mfa_required?, attributes?}`. `mfa_required` (default `false`) makes members need MFA even where the realm does not; it can only tighten. Refused in the system realm.
     * @param null|\Hearth\Generated\Admin\Model\AdminCreateOrganizationRequest $requestBody
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminCreateOrganizationForbiddenException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminOrganization : \Psr\Http\Message\ResponseInterface)
     */
    public function adminCreateOrganization(?\Hearth\Generated\Admin\Model\AdminCreateOrganizationRequest $requestBody = null, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminCreateOrganization($requestBody), $fetch);
    }
    /**
     * Refused when a member holds admin authority in the organization that the caller lacks.
     * @param string $id
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminDeleteOrganizationForbiddenException
     *
     * @return ($fetch is 'object' ? null : \Psr\Http\Message\ResponseInterface)
     */
    public function adminDeleteOrganization(string $id, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminDeleteOrganization($id), $fetch);
    }
    /**
     * @param string $id
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminGetOrganizationNotFoundException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminOrganization : \Psr\Http\Message\ResponseInterface)
     */
    public function adminGetOrganization(string $id, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminGetOrganization($id), $fetch);
    }
    /**
     * Body: `{display_name?, status? (active|suspended), member_limit?, mfa_required?, attributes?}`. A field left out keeps its value. A `slug` is refused with 400 (it is immutable). Suspending is checked against the admin privilege ceiling, like a delete.
     * @param string $id
     * @param null|\Hearth\Generated\Admin\Model\AdminUpdateOrganizationRequest $requestBody
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminUpdateOrganizationBadRequestException
     * @throws \Hearth\Generated\Admin\Exception\AdminUpdateOrganizationForbiddenException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminOrganization : \Psr\Http\Message\ResponseInterface)
     */
    public function adminUpdateOrganization(string $id, ?\Hearth\Generated\Admin\Model\AdminUpdateOrganizationRequest $requestBody = null, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminUpdateOrganization($id, $requestBody), $fetch);
    }
    /**
     * Requires `hearth.realm.admin`. Follow `next_cursor` until it is null.
     * @param string $id
     * @param array{
     *    "cursor"?: string,
     *    "limit"?: int,
     * } $queryParameters
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminListOrganizationInvitationsNotFoundException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminOrganizationInvitationPage : \Psr\Http\Message\ResponseInterface)
     */
    public function adminListOrganizationInvitations(string $id, array $queryParameters = [], string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminListOrganizationInvitations($id, $queryParameters), $fetch);
    }
    /**
     * Hearth sends the link by email and never returns it. `email_sent` tells whether the mail went out.
     * @param string $id
     * @param null|\Hearth\Generated\Admin\Model\AdminCreateOrganizationInvitationRequest $requestBody
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminCreateOrganizationInvitationNotFoundException
     * @throws \Hearth\Generated\Admin\Exception\AdminCreateOrganizationInvitationConflictException
     * @throws \Hearth\Generated\Admin\Exception\AdminCreateOrganizationInvitationTooManyRequestsException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminOrganizationInvitation : \Psr\Http\Message\ResponseInterface)
     */
    public function adminCreateOrganizationInvitation(string $id, ?\Hearth\Generated\Admin\Model\AdminCreateOrganizationInvitationRequest $requestBody = null, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminCreateOrganizationInvitation($id, $requestBody), $fetch);
    }
    /**
     * @param string $id
     * @param string $invitationId
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminRevokeOrganizationInvitationNotFoundException
     *
     * @return ($fetch is 'object' ? null : \Psr\Http\Message\ResponseInterface)
     */
    public function adminRevokeOrganizationInvitation(string $id, string $invitationId, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminRevokeOrganizationInvitation($id, $invitationId), $fetch);
    }
    /**
     * Requires `hearth.realm.admin`. Follow `next_cursor` until it is null.
     * @param string $id
     * @param array{
     *    "cursor"?: string,
     *    "limit"?: int,
     * } $queryParameters
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminListOrganizationMembersNotFoundException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminOrganizationMemberPage : \Psr\Http\Message\ResponseInterface)
     */
    public function adminListOrganizationMembers(string $id, array $queryParameters = [], string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminListOrganizationMembers($id, $queryParameters), $fetch);
    }
    /**
     * The user is a member at once and gets no email. To ask a person first, create an invitation.
     * @param string $id
     * @param null|\Hearth\Generated\Admin\Model\AdminAddOrganizationMemberRequest $requestBody
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminAddOrganizationMemberForbiddenException
     * @throws \Hearth\Generated\Admin\Exception\AdminAddOrganizationMemberNotFoundException
     * @throws \Hearth\Generated\Admin\Exception\AdminAddOrganizationMemberConflictException
     * @throws \Hearth\Generated\Admin\Exception\AdminAddOrganizationMemberUnprocessableEntityException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminOrganizationMember : \Psr\Http\Message\ResponseInterface)
     */
    public function adminAddOrganizationMember(string $id, ?\Hearth\Generated\Admin\Model\AdminAddOrganizationMemberRequest $requestBody = null, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminAddOrganizationMember($id, $requestBody), $fetch);
    }
    /**
     * The roles that the user held in this organization go too.
     * @param string $id
     * @param string $userId
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminRemoveOrganizationMemberForbiddenException
     * @throws \Hearth\Generated\Admin\Exception\AdminRemoveOrganizationMemberNotFoundException
     * @throws \Hearth\Generated\Admin\Exception\AdminRemoveOrganizationMemberConflictException
     *
     * @return ($fetch is 'object' ? null : \Psr\Http\Message\ResponseInterface)
     */
    public function adminRemoveOrganizationMember(string $id, string $userId, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminRemoveOrganizationMember($id, $userId), $fetch);
    }
    /**
     * @param string $id
     * @param string $userId
     * @param null|\Hearth\Generated\Admin\Model\AdminUpdateOrganizationMemberRequest $requestBody
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminUpdateOrganizationMemberForbiddenException
     * @throws \Hearth\Generated\Admin\Exception\AdminUpdateOrganizationMemberNotFoundException
     * @throws \Hearth\Generated\Admin\Exception\AdminUpdateOrganizationMemberConflictException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminOrganizationMember : \Psr\Http\Message\ResponseInterface)
     */
    public function adminUpdateOrganizationMember(string $id, string $userId, ?\Hearth\Generated\Admin\Model\AdminUpdateOrganizationMemberRequest $requestBody = null, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminUpdateOrganizationMember($id, $userId, $requestBody), $fetch);
    }
    /**
     * @param string $id
     * @param string $userId
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminRoleNameList : \Psr\Http\Message\ResponseInterface)
     */
    public function adminListAdditionalRoles(string $id, string $userId, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminListAdditionalRoles($id, $userId), $fetch);
    }
    /**
     * Body: `{role_name}`. The user must be a member (409 otherwise); a sub-admin may only give roles within its own permissions.
     * @param string $id
     * @param string $userId
     * @param null|\Hearth\Generated\Admin\Model\AdminAddAdditionalRoleRequest $requestBody
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminAddAdditionalRoleForbiddenException
     * @throws \Hearth\Generated\Admin\Exception\AdminAddAdditionalRoleNotFoundException
     * @throws \Hearth\Generated\Admin\Exception\AdminAddAdditionalRoleConflictException
     *
     * @return ($fetch is 'object' ? null : \Psr\Http\Message\ResponseInterface)
     */
    public function adminAddAdditionalRole(string $id, string $userId, ?\Hearth\Generated\Admin\Model\AdminAddAdditionalRoleRequest $requestBody = null, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminAddAdditionalRole($id, $userId, $requestBody), $fetch);
    }
    /**
     * Checked against the admin privilege ceiling.
     * @param string $id
     * @param string $userId
     * @param string $roleName
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     *
     * @return ($fetch is 'object' ? null : \Psr\Http\Message\ResponseInterface)
     */
    public function adminRemoveAdditionalRole(string $id, string $userId, string $roleName, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminRemoveAdditionalRole($id, $userId, $roleName), $fetch);
    }
    /**
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminPermissionsGetResponse200 : \Psr\Http\Message\ResponseInterface)
     */
    public function adminListPermissions(string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminListPermissions(), $fetch);
    }
    /**
     * @param array{
     *    "cursor"?: string,
     *    "limit"?: int,
     * } $queryParameters
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\V1RealmPage|\Hearth\Generated\Admin\Model\RpcStatus : \Psr\Http\Message\ResponseInterface)
     */
    public function identityAdminServiceListRealms(array $queryParameters = [], string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\IdentityAdminServiceListRealms($queryParameters), $fetch);
    }
    /**
     * @param string $id
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\RpcStatus : \Psr\Http\Message\ResponseInterface)
     */
    public function identityAdminServiceDeleteRealm(string $id, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\IdentityAdminServiceDeleteRealm($id), $fetch);
    }
    /**
     * @param string $id
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\V1Realm|\Hearth\Generated\Admin\Model\RpcStatus : \Psr\Http\Message\ResponseInterface)
     */
    public function identityAdminServiceGetRealm(string $id, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\IdentityAdminServiceGetRealm($id), $fetch);
    }
    /**
     * @param string $id
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminRealmBranding : \Psr\Http\Message\ResponseInterface)
     */
    public function adminGetRealmBranding(string $id, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminGetRealmBranding($id), $fetch);
    }
    /**
     * @param string $id
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     *
     * @return ($fetch is 'object' ? null : \Psr\Http\Message\ResponseInterface)
     */
    public function adminListRealmEmailTemplates(string $id, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminListRealmEmailTemplates($id), $fetch);
    }
    /**
     * @param string $id
     * @param string $kind
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminGetRealmEmailTemplateNotFoundException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminEmailTemplate : \Psr\Http\Message\ResponseInterface)
     */
    public function adminGetRealmEmailTemplate(string $id, string $kind, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminGetRealmEmailTemplate($id, $kind), $fetch);
    }
    /**
     * One round of at most 100 users; send `next` of the answer as `after` until it is null. A move needs a source realm that is suspended or archived, and deletes each user there once the account and its access are in the destination realm. Caller must be a system-realm admin (`hearth.realm.admin` or `hearth.admin`, with `X-Realm-ID` set to the system realm). A cluster refuses it.
     * @param string $id The realm that has the users
     * @param null|\Hearth\Generated\Admin\Model\AdminRealmsIdMoveUsersPostBody $requestBody
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminMoveRealmUsersForbiddenException
     * @throws \Hearth\Generated\Admin\Exception\AdminMoveRealmUsersNotFoundException
     * @throws \Hearth\Generated\Admin\Exception\AdminMoveRealmUsersConflictException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminRealmsIdMoveUsersPostResponse200 : \Psr\Http\Message\ResponseInterface)
     */
    public function adminMoveRealmUsers(string $id, ?\Hearth\Generated\Admin\Model\AdminRealmsIdMoveUsersPostBody $requestBody = null, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminMoveRealmUsers($id, $requestBody), $fetch);
    }
    /**
     * `publish` makes a new key and publishes its certificate in the SP metadata next to the old one, which goes on signing. `switch` signs with the new key and removes the old one. `now` does both at once, for a stolen key. The private key is never returned. Caller must be a system-realm admin, with `X-Realm-ID` set to the system realm.
     * @param string $id
     * @param array{
     *    "step": string,
     * } $queryParameters
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminReplaceSamlKeyBadRequestException
     * @throws \Hearth\Generated\Admin\Exception\AdminReplaceSamlKeyForbiddenException
     * @throws \Hearth\Generated\Admin\Exception\AdminReplaceSamlKeyConflictException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminRealmsIdReplaceSamlKeyPostResponse200 : \Psr\Http\Message\ResponseInterface)
     */
    public function adminReplaceSamlKey(string $id, array $queryParameters = [], string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminReplaceSamlKey($id, $queryParameters), $fetch);
    }
    /**
     * Publishes a new signing key and revokes every retired key for the realm. Tokens signed with the old key stop validating immediately, which is what makes this a usable remedy for a leaked key. A planned rotation may opt into a grace window with `grace_period_secs`; do not use it after a compromise, because the window protects whoever holds the leaked key too.
     * @param string $id
     * @param array{
     *    "grace_period_secs"?: int, //Seconds the retired key stays valid. Omit, or pass 0, to revoke it immediately. A value that is not a non-negative integer is rejected with 400.
     * } $queryParameters
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminRotateRealmSigningKeyBadRequestException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminRealmsIdRotateSigningKeyPostResponse200 : \Psr\Http\Message\ResponseInterface)
     */
    public function adminRotateRealmSigningKey(string $id, array $queryParameters = [], string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminRotateRealmSigningKey($id, $queryParameters), $fetch);
    }
    /**
     * Every token of the realm stops validating, its sessions are revoked and no new session starts until the realm is reinstated. Caller must be a system-realm admin (`hearth.realm.admin` or `hearth.admin`, with `X-Realm-ID` set to the system realm); the target realm's cross-realm trust policy applies. The system realm cannot be suspended. Audited in the target realm with the actor and old/new status. YAML reconciliation never clears a suspension.
     * @param string $id
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\IdentityAdminServiceSuspendRealmForbiddenException
     * @throws \Hearth\Generated\Admin\Exception\IdentityAdminServiceSuspendRealmNotFoundException
     * @throws \Hearth\Generated\Admin\Exception\IdentityAdminServiceSuspendRealmConflictException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\V1Realm : \Psr\Http\Message\ResponseInterface)
     */
    public function identityAdminServiceSuspendRealm(string $id, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\IdentityAdminServiceSuspendRealm($id), $fetch);
    }
    /**
     * Restores a suspended realm to active. Same gate as suspend. An archived realm is not revived (409): only reappearing in hearth.yaml does that.
     * @param string $id
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\IdentityAdminServiceUnsuspendRealmForbiddenException
     * @throws \Hearth\Generated\Admin\Exception\IdentityAdminServiceUnsuspendRealmNotFoundException
     * @throws \Hearth\Generated\Admin\Exception\IdentityAdminServiceUnsuspendRealmConflictException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\V1Realm : \Psr\Http\Message\ResponseInterface)
     */
    public function identityAdminServiceUnsuspendRealm(string $id, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\IdentityAdminServiceUnsuspendRealm($id), $fetch);
    }
    /**
     * A policy says what an administrator of the system realm may do in this realm. A realm without a policy allows everything.
     * @param string $realmId
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\CrossRealmPolicyList : \Psr\Http\Message\ResponseInterface)
     */
    public function adminListCrossRealmPolicies(string $realmId, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminListCrossRealmPolicies($realmId), $fetch);
    }
    /**
     * @param string $realmId
     * @param null|\Hearth\Generated\Admin\Model\CreateCrossRealmPolicyRequest $requestBody
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminCreateCrossRealmPolicyBadRequestException
     * @throws \Hearth\Generated\Admin\Exception\AdminCreateCrossRealmPolicyForbiddenException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\CrossRealmPolicy : \Psr\Http\Message\ResponseInterface)
     */
    public function adminCreateCrossRealmPolicy(string $realmId, ?\Hearth\Generated\Admin\Model\CreateCrossRealmPolicyRequest $requestBody = null, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminCreateCrossRealmPolicy($realmId, $requestBody), $fetch);
    }
    /**
     * @param string $realmId
     * @param string $policyId
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminDeleteCrossRealmPolicyNotFoundException
     *
     * @return ($fetch is 'object' ? null : \Psr\Http\Message\ResponseInterface)
     */
    public function adminDeleteCrossRealmPolicy(string $realmId, string $policyId, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminDeleteCrossRealmPolicy($realmId, $policyId), $fetch);
    }
    /**
     * @param string $realmId
     * @param string $userId
     * @param null|\Hearth\Generated\Admin\Model\AdminRealmsRealmIdUsersUserIdRequiredActionsPatchBody $requestBody
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminPatchUserRequiredActionsBadRequestException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\V1User : \Psr\Http\Message\ResponseInterface)
     */
    public function adminPatchUserRequiredActions(string $realmId, string $userId, ?\Hearth\Generated\Admin\Model\AdminRealmsRealmIdUsersUserIdRequiredActionsPatchBody $requestBody = null, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminPatchUserRequiredActions($realmId, $userId, $requestBody), $fetch);
    }
    /**
     * Requires `hearth.realm.admin`. Follow `next_cursor` until it is null.
     * @param array{
     *    "cursor"?: string,
     *    "limit"?: int,
     * } $queryParameters
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminRolePage : \Psr\Http\Message\ResponseInterface)
     */
    public function adminListRoles(array $queryParameters = [], string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminListRoles($queryParameters), $fetch);
    }
    /**
     * @param null|\Hearth\Generated\Admin\Model\AdminCreateRoleRequest $requestBody
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminCreateRoleBadRequestException
     * @throws \Hearth\Generated\Admin\Exception\AdminCreateRoleConflictException
     * @throws \Hearth\Generated\Admin\Exception\AdminCreateRoleRequestEntityTooLargeException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminRole : \Psr\Http\Message\ResponseInterface)
     */
    public function adminCreateRole(?\Hearth\Generated\Admin\Model\AdminCreateRoleRequest $requestBody = null, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminCreateRole($requestBody), $fetch);
    }
    /**
     * @param string $id
     * @param array{
     *    "cascade"?: bool, //Also remove the role's assignments, parent links and extra org-role rows. Without it a referenced role answers `409 role_in_use`.
     * } $queryParameters
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminDeleteRoleNotFoundException
     * @throws \Hearth\Generated\Admin\Exception\AdminDeleteRoleConflictException
     *
     * @return ($fetch is 'object' ? null : \Psr\Http\Message\ResponseInterface)
     */
    public function adminDeleteRole(string $id, array $queryParameters = [], string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminDeleteRole($id, $queryParameters), $fetch);
    }
    /**
     * @param string $id
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminGetRoleNotFoundException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminRole : \Psr\Http\Message\ResponseInterface)
     */
    public function adminGetRole(string $id, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminGetRole($id), $fetch);
    }
    /**
     * Absent fields are unchanged; `description` null clears it.
     * @param string $id
     * @param null|\Hearth\Generated\Admin\Model\AdminUpdateRoleRequest $requestBody
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminUpdateRoleBadRequestException
     * @throws \Hearth\Generated\Admin\Exception\AdminUpdateRoleForbiddenException
     * @throws \Hearth\Generated\Admin\Exception\AdminUpdateRoleNotFoundException
     * @throws \Hearth\Generated\Admin\Exception\AdminUpdateRoleConflictException
     * @throws \Hearth\Generated\Admin\Exception\AdminUpdateRoleRequestEntityTooLargeException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminRole : \Psr\Http\Message\ResponseInterface)
     */
    public function adminUpdateRole(string $id, ?\Hearth\Generated\Admin\Model\AdminUpdateRoleRequest $requestBody = null, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminUpdateRole($id, $requestBody), $fetch);
    }
    /**
     * @param string $id
     * @param array{
     *    "cursor"?: string,
     *    "limit"?: int,
     * } $queryParameters
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminRoleMemberPage : \Psr\Http\Message\ResponseInterface)
     */
    public function adminListRoleMembers(string $id, array $queryParameters = [], string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminListRoleMembers($id, $queryParameters), $fetch);
    }
    /**
     * @param string $id
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminRevokeSessionBadRequestException
     * @throws \Hearth\Generated\Admin\Exception\AdminRevokeSessionNotFoundException
     *
     * @return ($fetch is 'object' ? null : \Psr\Http\Message\ResponseInterface)
     */
    public function adminRevokeSession(string $id, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminRevokeSession($id), $fetch);
    }
    /**
     * The filters go together. A query parameter that is not known is ignored.
     * @param array{
     *    "cursor"?: string, //`next_cursor` of the page before
     *    "limit"?: int, //From 1 to 100; a value outside becomes the nearest of the two
     *    "search"?: string, //Part of the email address or of the display name
     *    "email"?: string, //Exact email match
     *    "username"?: string, //Part of the display name
     *    "status"?: string,
     *    "attr"?: string, //An attribute as `key:value`
     * } $queryParameters
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\IdentityAdminServiceListUsersBadRequestException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\V1UserPage|\Hearth\Generated\Admin\Model\RpcStatus : \Psr\Http\Message\ResponseInterface)
     */
    public function identityAdminServiceListUsers(array $queryParameters = [], string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\IdentityAdminServiceListUsers($queryParameters), $fetch);
    }
    /**
     * @param null|\Hearth\Generated\Admin\Model\V1CreateUserRequest $requestBody
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\V1User|\Hearth\Generated\Admin\Model\RpcStatus : \Psr\Http\Message\ResponseInterface)
     */
    public function identityAdminServiceCreateUser(?\Hearth\Generated\Admin\Model\V1CreateUserRequest $requestBody = null, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\IdentityAdminServiceCreateUser($requestBody), $fetch);
    }
    /**
     * An entry that fails gets an error in `results`, and the other entries continue. `create` reads `users`, `disable` reads `user_ids`.
     * @param null|\Hearth\Generated\Admin\Model\AdminBulkUsersRequest $requestBody
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminBulkUsersBadRequestException
     * @throws \Hearth\Generated\Admin\Exception\AdminBulkUsersForbiddenException
     * @throws \Hearth\Generated\Admin\Exception\AdminBulkUsersConflictException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminBulkUsersAnswer : \Psr\Http\Message\ResponseInterface)
     */
    public function adminBulkUsers(?\Hearth\Generated\Admin\Model\AdminBulkUsersRequest $requestBody = null, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminBulkUsers($requestBody), $fetch);
    }
    /**
     * @param array{
     *    "format"?: string, //`ndjson` for one user per line; JSON without it
     *    "email"?: string, //Exact email match
     *    "username"?: string, //Part of the display name
     *    "status"?: string,
     *    "attr"?: string, //An attribute as `key:value`
     * } $queryParameters
     * @param array $accept Accept content header application/json|application/x-ndjson
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminExportUsersBadRequestException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminUserExport : \Psr\Http\Message\ResponseInterface)
     */
    public function adminExportUsers(array $queryParameters = [], string $fetch = self::FETCH_OBJECT, array $accept = [])
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminExportUsers($queryParameters, $accept), $fetch);
    }
    /**
     * Creates one user for each entry. An entry that fails gets an error in `results`, and the other entries continue. A request takes at most 10,000 entries and a body of at most 16 MiB; the import checks the admin token before it reads the body.
     * @param null|\Hearth\Generated\Admin\Model\AdminImportUsersRequest $requestBody
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminImportUsersAnswer : \Psr\Http\Message\ResponseInterface)
     */
    public function adminImportUsers(?\Hearth\Generated\Admin\Model\AdminImportUsersRequest $requestBody = null, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminImportUsers($requestBody), $fetch);
    }
    /**
     * @param string $id
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\RpcStatus : \Psr\Http\Message\ResponseInterface)
     */
    public function identityAdminServiceDeleteUser(string $id, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\IdentityAdminServiceDeleteUser($id), $fetch);
    }
    /**
     * @param string $id
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\V1User|\Hearth\Generated\Admin\Model\RpcStatus : \Psr\Http\Message\ResponseInterface)
     */
    public function identityAdminServiceGetUser(string $id, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\IdentityAdminServiceGetUser($id), $fetch);
    }
    /**
     * @param string $id
     * @param null|\Hearth\Generated\Admin\Model\V1UpdateUserRequest $requestBody
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\V1User|\Hearth\Generated\Admin\Model\RpcStatus : \Psr\Http\Message\ResponseInterface)
     */
    public function identityAdminServiceUpdateUser(string $id, ?\Hearth\Generated\Admin\Model\V1UpdateUserRequest $requestBody = null, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\IdentityAdminServiceUpdateUser($id, $requestBody), $fetch);
    }
    /**
     * @param string $id The user's ID.
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\V1SendPasswordEmailResponse|\Hearth\Generated\Admin\Model\RpcStatus : \Psr\Http\Message\ResponseInterface)
     */
    public function identityAdminServiceSendPasswordEmail(string $id, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\IdentityAdminServiceSendPasswordEmail($id), $fetch);
    }
    /**
     * @param string $id
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminUserPermissionList : \Psr\Http\Message\ResponseInterface)
     */
    public function adminListUserPermissions(string $id, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminListUserPermissions($id), $fetch);
    }
    /**
     * A sub-admin may grant only a permission it holds; `granted_by` is the caller.
     * @param string $id
     * @param null|\Hearth\Generated\Admin\Model\AdminUsersIdPermissionsPostBody $requestBody
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminGrantUserPermissionBadRequestException
     * @throws \Hearth\Generated\Admin\Exception\AdminGrantUserPermissionForbiddenException
     * @throws \Hearth\Generated\Admin\Exception\AdminGrantUserPermissionNotFoundException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminUserPermission : \Psr\Http\Message\ResponseInterface)
     */
    public function adminGrantUserPermission(string $id, ?\Hearth\Generated\Admin\Model\AdminUsersIdPermissionsPostBody $requestBody = null, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminGrantUserPermission($id, $requestBody), $fetch);
    }
    /**
     * Add `?org_id=` for an org-scoped grant. Checked against the admin privilege ceiling.
     * @param string $id
     * @param string $permission
     * @param array{
     *    "org_id"?: string,
     * } $queryParameters
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminRevokeUserPermissionForbiddenException
     *
     * @return ($fetch is 'object' ? null : \Psr\Http\Message\ResponseInterface)
     */
    public function adminRevokeUserPermission(string $id, string $permission, array $queryParameters = [], string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminRevokeUserPermission($id, $permission, $queryParameters), $fetch);
    }
    /**
     * @param string $id
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminListUserAssignmentsNotFoundException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminRoleAssignmentList : \Psr\Http\Message\ResponseInterface)
     */
    public function adminListUserAssignments(string $id, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminListUserAssignments($id), $fetch);
    }
    /**
     * Realm-wide, or inside one organization when `org_id` is set.
     * @param string $id
     * @param null|\Hearth\Generated\Admin\Model\AdminAssignRoleRequest $requestBody
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminAssignUserRoleBadRequestException
     * @throws \Hearth\Generated\Admin\Exception\AdminAssignUserRoleForbiddenException
     * @throws \Hearth\Generated\Admin\Exception\AdminAssignUserRoleNotFoundException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminRoleAssignment : \Psr\Http\Message\ResponseInterface)
     */
    public function adminAssignUserRole(string $id, ?\Hearth\Generated\Admin\Model\AdminAssignRoleRequest $requestBody = null, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminAssignUserRole($id, $requestBody), $fetch);
    }
    /**
     * @param string $id
     * @param array{
     *    "cursor"?: string, //`next_cursor` of the page before
     *    "limit"?: int, //From 1 to 100; a value outside becomes the nearest of the two
     * } $queryParameters
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminListUserSessionsBadRequestException
     * @throws \Hearth\Generated\Admin\Exception\AdminListUserSessionsNotFoundException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminSessionPage : \Psr\Http\Message\ResponseInterface)
     */
    public function adminListUserSessions(string $id, array $queryParameters = [], string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminListUserSessions($id, $queryParameters), $fetch);
    }
    /**
     * @param string $userId
     * @param array{
     *    "realm_id"?: string,
     * } $queryParameters
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\V1ListUserConsentsResponse|\Hearth\Generated\Admin\Model\RpcStatus : \Psr\Http\Message\ResponseInterface)
     */
    public function rbacAdminServiceListUserConsents(string $userId, array $queryParameters = [], string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\RbacAdminServiceListUserConsents($userId, $queryParameters), $fetch);
    }
    /**
     * @param string $userId
     * @param string $clientId
     * @param array{
     *    "realm_id"?: string,
     * } $queryParameters
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\RpcStatus : \Psr\Http\Message\ResponseInterface)
     */
    public function rbacAdminServiceRevokeConsent(string $userId, string $clientId, array $queryParameters = [], string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\RbacAdminServiceRevokeConsent($userId, $clientId, $queryParameters), $fetch);
    }
    /**
     * @param string $userId
     * @param array{
     *    "realm_id"?: string,
     *    "org_id"?: string, //optional; empty means realm-only
     *    "scope"?: string, //optional; empty means no narrowing
     * } $queryParameters
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\V1ResolveEffectivePermissionsResponse|\Hearth\Generated\Admin\Model\RpcStatus : \Psr\Http\Message\ResponseInterface)
     */
    public function rbacAdminServiceResolveEffectivePermissions(string $userId, array $queryParameters = [], string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\RbacAdminServiceResolveEffectivePermissions($userId, $queryParameters), $fetch);
    }
    /**
     * @param array{
     *    "enabled_only"?: bool,
     * } $queryParameters
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminWebhooksGetResponse200 : \Psr\Http\Message\ResponseInterface)
     */
    public function adminListWebhooks(array $queryParameters = [], string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminListWebhooks($queryParameters), $fetch);
    }
    /**
     * @param null|\Hearth\Generated\Admin\Model\AdminCreateWebhookRequest $requestBody
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminCreateWebhookUnprocessableEntityException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminWebhook : \Psr\Http\Message\ResponseInterface)
     */
    public function adminCreateWebhook(?\Hearth\Generated\Admin\Model\AdminCreateWebhookRequest $requestBody = null, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminCreateWebhook($requestBody), $fetch);
    }
    /**
     * @param string $id
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminDeleteWebhookNotFoundException
     *
     * @return ($fetch is 'object' ? null : \Psr\Http\Message\ResponseInterface)
     */
    public function adminDeleteWebhook(string $id, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminDeleteWebhook($id), $fetch);
    }
    /**
     * @param string $id
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminGetWebhookNotFoundException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminWebhook : \Psr\Http\Message\ResponseInterface)
     */
    public function adminGetWebhook(string $id, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminGetWebhook($id), $fetch);
    }
    /**
     * @param string $id
     * @param null|\Hearth\Generated\Admin\Model\AdminUpdateWebhookRequest $requestBody
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     * @throws \Hearth\Generated\Admin\Exception\AdminUpdateWebhookNotFoundException
     * @throws \Hearth\Generated\Admin\Exception\AdminUpdateWebhookUnprocessableEntityException
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminWebhook : \Psr\Http\Message\ResponseInterface)
     */
    public function adminUpdateWebhook(string $id, ?\Hearth\Generated\Admin\Model\AdminUpdateWebhookRequest $requestBody = null, string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminUpdateWebhook($id, $requestBody), $fetch);
    }
    /**
     * @param string $id
     * @param array{
     *    "limit"?: int,
     * } $queryParameters
     * @param string $fetch Fetch mode to use (can be OBJECT or RESPONSE)
     *
     * @return ($fetch is 'object' ? null|\Hearth\Generated\Admin\Model\AdminWebhooksIdDeliveriesGetResponse200 : \Psr\Http\Message\ResponseInterface)
     */
    public function adminListWebhookDeliveries(string $id, array $queryParameters = [], string $fetch = self::FETCH_OBJECT)
    {
        return $this->executeEndpoint(new \Hearth\Generated\Admin\Endpoint\AdminListWebhookDeliveries($id, $queryParameters), $fetch);
    }
    public static function create($httpClient = null, array $additionalPlugins = [], array $additionalNormalizers = [])
    {
        if (null === $httpClient) {
            $httpClient = \Http\Discovery\Psr18ClientDiscovery::find();
            $plugins = [];
            if (count($additionalPlugins) > 0) {
                $plugins = array_merge($plugins, $additionalPlugins);
            }
            $httpClient = new \Http\Client\Common\PluginClient($httpClient, $plugins);
        }
        $requestFactory = \Http\Discovery\Psr17FactoryDiscovery::findRequestFactory();
        $streamFactory = \Http\Discovery\Psr17FactoryDiscovery::findStreamFactory();
        $normalizers = [new \Symfony\Component\Serializer\Normalizer\ArrayDenormalizer(), new \Hearth\Generated\Admin\Normalizer\JaneObjectNormalizer()];
        if (count($additionalNormalizers) > 0) {
            $normalizers = array_merge($normalizers, $additionalNormalizers);
        }
        $serializer = new \Symfony\Component\Serializer\Serializer($normalizers, [new \Symfony\Component\Serializer\Encoder\JsonEncoder(new \Symfony\Component\Serializer\Encoder\JsonEncode(), new \Symfony\Component\Serializer\Encoder\JsonDecode(['json_decode_associative' => true])), new \Hearth\Generated\Admin\Runtime\Client\FormEncoder()]);
        return new static($httpClient, $requestFactory, $serializer, $streamFactory);
    }
}