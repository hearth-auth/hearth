// Primary entry point — recommended for all new integrations.
export { HearthClient } from "./hearth-client.js";

// PKCE browser utilities (RFC 7636).
export {
  generateCodeVerifier,
  generateCodeChallenge,
  buildAuthorizationUrl,
  startLogin,
} from "./pkce.js";
export type {
  BuildAuthorizationUrlOptions,
  AuthorizationUrlResult,
  LoginOptions,
  StartLoginOptions,
  StartLoginResult,
} from "./pkce.js";
export type { HearthClientConfig, OidcConfiguration } from "./hearth-client.js";

// Lower-level primitives (JWKS and introspection).
export { DEFAULT_AUDIENCE, JwksClient } from "./jwks-client.js";
export type { JwksClientConfig, VerifyOptions } from "./jwks-client.js";
export { IntrospectionClient } from "./introspection-client.js";
export type { IntrospectionClientConfig, IntrospectionResult } from "./introspection-client.js";

// Error types (spec §5).
export {
  AuthorizationModeMismatchError,
  ConfigurationError,
  DiscoveryError,
  HearthSdkError,
  IntrospectionError,
  JWKSFetchError,
  OAuthFlowError,
  RequiredActionError,
  TokenAudienceError,
  TokenExpiredError,
  TokenInvalidError,
  TokenIssuerError,
  TokenNotYetValidError,
  TokenVerificationError,
} from "./errors.js";

// Mode-aware permission checks and request middleware (HEA-923).
// Next.js helpers live at `@hearth-auth/sdk/nextjs` and `@hearth-auth/sdk/nextjs/edge`,
// React bindings at `@hearth-auth/sdk/react`: nothing exported here may import a framework.
export {
  assertMiddlewareOptions,
  authenticateRequest,
  hearthFastifyHook,
  hearthMiddleware,
  requirePermission,
} from "./middleware.js";
export type {
  FastifyReplyLike,
  FastifyRequestLike,
  HearthAuthErrorBody,
  HearthAuthResult,
  HearthMiddlewareOptions,
  MiddlewareRequest,
  MiddlewareResponse,
  PermissionChecker,
  RequirePermissionOptions,
} from "./middleware.js";

// Claims API (spec §4).
export { Claims } from "./claims.js";

// Lower-level API client (kept for backwards-compatibility).
export { HearthApiClient, HearthError } from "./client.js";
export type { HearthApiClientConfig, HandleCallbackParams } from "./client.js";
export { AdminClient } from "./admin.js";
export type {
  AdminApplication,
  AdminGroup,
  AdminRole,
  CreateApplicationParams,
  CreateGroupParams,
  AddMemberParams,
  AssignUserRoleParams,
  CreateInvitationParams,
  CreateOrganizationParams,
  CreateRoleParams,
  Organization,
  OrganizationInvitation,
  OrganizationMember,
  RoleAssignment,
  UpdateApplicationParams,
  UpdateGroupParams,
  UpdateMemberParams,
  UpdateOrganizationParams,
  UpdateRoleParams,
} from "./admin.js";
export { createHearth } from "./hearth.js";
export type { HearthFacade, HearthHttpClient, HearthOptions } from "./hearth.js";
export type {
  AccessTokenAuthorizationMode,
  AuthorizeParams,
  AuthorizePermissionOptions,
  AuthorizeResponse,
  BootstrapResponse,
  CreateUserParams,
  ExchangeCodeOptions,
  JwksDocument,
  JsonWebKey,
  LoginBeginResult,
  MePermissionsResponse,
  OAuthClient,
  PageOptions,
  PageResponse,
  RegisterClientParams,
  Realm,
  StepUpAssertion,
  StepUpProof,
  TokenExchangeParams,
  DeviceAuthorizationResponse,
  TokenResponse,
  UpdateRealmParams,
  UpdateUserParams,
  UserStatus,
  User,
  UserInfoResponse,
  WebAuthnAllowCredential,
  WebAuthnRegistrationBeginResponse,
  WebAuthnRegistrationCompleteRequest,
  WebAuthnRegistrationCompleteResponse,
  WebAuthnAuthenticationBeginResponse,
  WebAuthnAuthenticationCompleteRequest,
  WebAuthnAuthenticationCompleteResponse,
} from "./types.js";

// Browser auth: PKCE login facade for SPAs; token getters live on the returned object.
export { createHearthAuth } from "./browser-auth.js";
export type { AuthConfig, AuthStorage, HearthBrowserAuth, TokenStorage } from "./browser-auth.js";
