<?php

namespace Hearth\Generated\Admin\Model;

use Hearth\Generated\Admin\Runtime\AdditionalAndPatternProperties;
use Hearth\Generated\Admin\Runtime\AdditionalPropertiesInterface;
class V1OAuthClient implements AdditionalPropertiesInterface
{
    use AdditionalAndPatternProperties;
    /**
     * @var array
     */
    protected $initialized = [];
    public function isInitialized($property): bool
    {
        return array_key_exists($property, $this->initialized);
    }
    /**
     * @var string|null
     */
    protected $clientId;
    /**
     * @var string|null
     */
    protected $clientName;
    /**
     * @var list<string>|null
     */
    protected $redirectUris;
    /**
     * @var int|null
     */
    protected $createdAt;
    /**
     * @var bool|null
     */
    protected $isConfidential;
    /**
     * @var list<string>|null
     */
    protected $grantTypes;
    /**
     * Controls how access-token authorization data is exposed to resource servers.
     * 
     *  - EMBEDDED: Permissions, roles, and groups are embedded in the JWT at issuance (default).
     *  - INTROSPECTION: JWT carries only identity claims; resource servers call /introspect.
     *  - DECISION: JWT carries only identity claims; resource servers call POST /oauth/authorize.
     *
     * @var string|null
     */
    protected $accessTokenAuthorization = 'EMBEDDED';
    /**
     * The algorithm this client's ID tokens are signed with: "RS256" or "EdDSA".
     *
     * @var string|null
     */
    protected $idTokenSignedResponseAlg;
    /**
     * The client secret Hearth generated for a confidential client. Present
     * only in the response that created the client (token_endpoint_auth_method
     * "client_secret_basic" or "client_secret_post"); never returned again.
     * Store it on receipt: Hearth keeps only its hash. Also set, once, by
     * RegenerateApplicationSecret.
     *
     * @var string|null
     */
    protected $clientSecret;
    /**
     * RFC 9449 s5.2: when true, every token request from this client must carry
     * a DPoP proof, and every token it gets is bound to the proof's key.
     *
     * @var bool|null
     */
    protected $dpopBoundAccessTokens;
    /**
     * When true (the default), every authorization request from this client
     * must carry a PKCE S256 code_challenge. Only a confidential client can
     * have false; a public client always needs PKCE. Always set in a response.
     *
     * @var bool|null
     */
    protected $requirePkce;
    /**
     * Controls whether a client is trusted as a first-party application.
     * 
     * FirstParty clients skip the consent screen and receive the full
     * `permissions`, `roles`, and `groups` claims in issued JWTs.  ThirdParty
     * clients are shown the consent screen and do not receive those claims.
     * Unspecified defaults to ThirdParty on the DCR path; on the authenticated
     * admin path the caller must pass FIRST_PARTY explicitly to grant first-party
     * trust.
     *
     * @var string|null
     */
    protected $trustLevel = 'CLIENT_TRUST_LEVEL_UNSPECIFIED';
    /**
     * Whether a user is asked for consent before this client gets a token.
     *
     * @var bool|null
     */
    protected $requireConsent;
    /**
     * Where Hearth sends a logout token when a session of this client ends.
     *
     * @var string|null
     */
    protected $backchannelLogoutUri;
    /**
     * The page of this client that Hearth loads in the browser at sign-out.
     *
     * @var string|null
     */
    protected $frontchannelLogoutUri;
    /**
     * The addresses this client may send a user to after sign-out.
     *
     * @var list<string>|null
     */
    protected $postLogoutRedirectUris;
    /**
     * The name of this client in hearth.yaml and in claim rules.
     *
     * @var string|null
     */
    protected $slug;
    /**
     * The scopes this client may ask for. Empty means no limit of its own.
     *
     * @var list<string>|null
     */
    protected $declaredScopes;
    /**
     * @return string|null
     */
    public function getClientId(): ?string
    {
        return $this->clientId;
    }
    /**
     * @param string|null $clientId
     *
     * @return self
     */
    public function setClientId(?string $clientId): self
    {
        $this->initialized['clientId'] = true;
        $this->clientId = $clientId;
        return $this;
    }
    /**
     * @return string|null
     */
    public function getClientName(): ?string
    {
        return $this->clientName;
    }
    /**
     * @param string|null $clientName
     *
     * @return self
     */
    public function setClientName(?string $clientName): self
    {
        $this->initialized['clientName'] = true;
        $this->clientName = $clientName;
        return $this;
    }
    /**
     * @return list<string>|null
     */
    public function getRedirectUris(): ?array
    {
        return $this->redirectUris;
    }
    /**
     * @param list<string>|null $redirectUris
     *
     * @return self
     */
    public function setRedirectUris(?array $redirectUris): self
    {
        $this->initialized['redirectUris'] = true;
        $this->redirectUris = $redirectUris;
        return $this;
    }
    /**
     * @return int|null
     */
    public function getCreatedAt(): ?int
    {
        return $this->createdAt;
    }
    /**
     * @param int|null $createdAt
     *
     * @return self
     */
    public function setCreatedAt(?int $createdAt): self
    {
        $this->initialized['createdAt'] = true;
        $this->createdAt = $createdAt;
        return $this;
    }
    /**
     * @return bool|null
     */
    public function getIsConfidential(): ?bool
    {
        return $this->isConfidential;
    }
    /**
     * @param bool|null $isConfidential
     *
     * @return self
     */
    public function setIsConfidential(?bool $isConfidential): self
    {
        $this->initialized['isConfidential'] = true;
        $this->isConfidential = $isConfidential;
        return $this;
    }
    /**
     * @return list<string>|null
     */
    public function getGrantTypes(): ?array
    {
        return $this->grantTypes;
    }
    /**
     * @param list<string>|null $grantTypes
     *
     * @return self
     */
    public function setGrantTypes(?array $grantTypes): self
    {
        $this->initialized['grantTypes'] = true;
        $this->grantTypes = $grantTypes;
        return $this;
    }
    /**
     * Controls how access-token authorization data is exposed to resource servers.
     * 
     *  - EMBEDDED: Permissions, roles, and groups are embedded in the JWT at issuance (default).
     *  - INTROSPECTION: JWT carries only identity claims; resource servers call /introspect.
     *  - DECISION: JWT carries only identity claims; resource servers call POST /oauth/authorize.
     *
     * @return string|null
     */
    public function getAccessTokenAuthorization(): ?string
    {
        return $this->accessTokenAuthorization;
    }
    /**
    * Controls how access-token authorization data is exposed to resource servers.
    
    - EMBEDDED: Permissions, roles, and groups are embedded in the JWT at issuance (default).
    - INTROSPECTION: JWT carries only identity claims; resource servers call /introspect.
    - DECISION: JWT carries only identity claims; resource servers call POST /oauth/authorize.
    *
    * @param string|null $accessTokenAuthorization
    *
    * @return self
    */
    public function setAccessTokenAuthorization(?string $accessTokenAuthorization): self
    {
        $this->initialized['accessTokenAuthorization'] = true;
        $this->accessTokenAuthorization = $accessTokenAuthorization;
        return $this;
    }
    /**
     * The algorithm this client's ID tokens are signed with: "RS256" or "EdDSA".
     *
     * @return string|null
     */
    public function getIdTokenSignedResponseAlg(): ?string
    {
        return $this->idTokenSignedResponseAlg;
    }
    /**
     * The algorithm this client's ID tokens are signed with: "RS256" or "EdDSA".
     *
     * @param string|null $idTokenSignedResponseAlg
     *
     * @return self
     */
    public function setIdTokenSignedResponseAlg(?string $idTokenSignedResponseAlg): self
    {
        $this->initialized['idTokenSignedResponseAlg'] = true;
        $this->idTokenSignedResponseAlg = $idTokenSignedResponseAlg;
        return $this;
    }
    /**
     * The client secret Hearth generated for a confidential client. Present
     * only in the response that created the client (token_endpoint_auth_method
     * "client_secret_basic" or "client_secret_post"); never returned again.
     * Store it on receipt: Hearth keeps only its hash. Also set, once, by
     * RegenerateApplicationSecret.
     *
     * @return string|null
     */
    public function getClientSecret(): ?string
    {
        return $this->clientSecret;
    }
    /**
    * The client secret Hearth generated for a confidential client. Present
    only in the response that created the client (token_endpoint_auth_method
    "client_secret_basic" or "client_secret_post"); never returned again.
    Store it on receipt: Hearth keeps only its hash. Also set, once, by
    RegenerateApplicationSecret.
    *
    * @param string|null $clientSecret
    *
    * @return self
    */
    public function setClientSecret(?string $clientSecret): self
    {
        $this->initialized['clientSecret'] = true;
        $this->clientSecret = $clientSecret;
        return $this;
    }
    /**
     * RFC 9449 s5.2: when true, every token request from this client must carry
     * a DPoP proof, and every token it gets is bound to the proof's key.
     *
     * @return bool|null
     */
    public function getDpopBoundAccessTokens(): ?bool
    {
        return $this->dpopBoundAccessTokens;
    }
    /**
    * RFC 9449 s5.2: when true, every token request from this client must carry
    a DPoP proof, and every token it gets is bound to the proof's key.
    *
    * @param bool|null $dpopBoundAccessTokens
    *
    * @return self
    */
    public function setDpopBoundAccessTokens(?bool $dpopBoundAccessTokens): self
    {
        $this->initialized['dpopBoundAccessTokens'] = true;
        $this->dpopBoundAccessTokens = $dpopBoundAccessTokens;
        return $this;
    }
    /**
     * When true (the default), every authorization request from this client
     * must carry a PKCE S256 code_challenge. Only a confidential client can
     * have false; a public client always needs PKCE. Always set in a response.
     *
     * @return bool|null
     */
    public function getRequirePkce(): ?bool
    {
        return $this->requirePkce;
    }
    /**
    * When true (the default), every authorization request from this client
    must carry a PKCE S256 code_challenge. Only a confidential client can
    have false; a public client always needs PKCE. Always set in a response.
    *
    * @param bool|null $requirePkce
    *
    * @return self
    */
    public function setRequirePkce(?bool $requirePkce): self
    {
        $this->initialized['requirePkce'] = true;
        $this->requirePkce = $requirePkce;
        return $this;
    }
    /**
     * Controls whether a client is trusted as a first-party application.
     * 
     * FirstParty clients skip the consent screen and receive the full
     * `permissions`, `roles`, and `groups` claims in issued JWTs.  ThirdParty
     * clients are shown the consent screen and do not receive those claims.
     * Unspecified defaults to ThirdParty on the DCR path; on the authenticated
     * admin path the caller must pass FIRST_PARTY explicitly to grant first-party
     * trust.
     *
     * @return string|null
     */
    public function getTrustLevel(): ?string
    {
        return $this->trustLevel;
    }
    /**
    * Controls whether a client is trusted as a first-party application.
    
    FirstParty clients skip the consent screen and receive the full
    `permissions`, `roles`, and `groups` claims in issued JWTs.  ThirdParty
    clients are shown the consent screen and do not receive those claims.
    Unspecified defaults to ThirdParty on the DCR path; on the authenticated
    admin path the caller must pass FIRST_PARTY explicitly to grant first-party
    trust.
    *
    * @param string|null $trustLevel
    *
    * @return self
    */
    public function setTrustLevel(?string $trustLevel): self
    {
        $this->initialized['trustLevel'] = true;
        $this->trustLevel = $trustLevel;
        return $this;
    }
    /**
     * Whether a user is asked for consent before this client gets a token.
     *
     * @return bool|null
     */
    public function getRequireConsent(): ?bool
    {
        return $this->requireConsent;
    }
    /**
     * Whether a user is asked for consent before this client gets a token.
     *
     * @param bool|null $requireConsent
     *
     * @return self
     */
    public function setRequireConsent(?bool $requireConsent): self
    {
        $this->initialized['requireConsent'] = true;
        $this->requireConsent = $requireConsent;
        return $this;
    }
    /**
     * Where Hearth sends a logout token when a session of this client ends.
     *
     * @return string|null
     */
    public function getBackchannelLogoutUri(): ?string
    {
        return $this->backchannelLogoutUri;
    }
    /**
     * Where Hearth sends a logout token when a session of this client ends.
     *
     * @param string|null $backchannelLogoutUri
     *
     * @return self
     */
    public function setBackchannelLogoutUri(?string $backchannelLogoutUri): self
    {
        $this->initialized['backchannelLogoutUri'] = true;
        $this->backchannelLogoutUri = $backchannelLogoutUri;
        return $this;
    }
    /**
     * The page of this client that Hearth loads in the browser at sign-out.
     *
     * @return string|null
     */
    public function getFrontchannelLogoutUri(): ?string
    {
        return $this->frontchannelLogoutUri;
    }
    /**
     * The page of this client that Hearth loads in the browser at sign-out.
     *
     * @param string|null $frontchannelLogoutUri
     *
     * @return self
     */
    public function setFrontchannelLogoutUri(?string $frontchannelLogoutUri): self
    {
        $this->initialized['frontchannelLogoutUri'] = true;
        $this->frontchannelLogoutUri = $frontchannelLogoutUri;
        return $this;
    }
    /**
     * The addresses this client may send a user to after sign-out.
     *
     * @return list<string>|null
     */
    public function getPostLogoutRedirectUris(): ?array
    {
        return $this->postLogoutRedirectUris;
    }
    /**
     * The addresses this client may send a user to after sign-out.
     *
     * @param list<string>|null $postLogoutRedirectUris
     *
     * @return self
     */
    public function setPostLogoutRedirectUris(?array $postLogoutRedirectUris): self
    {
        $this->initialized['postLogoutRedirectUris'] = true;
        $this->postLogoutRedirectUris = $postLogoutRedirectUris;
        return $this;
    }
    /**
     * The name of this client in hearth.yaml and in claim rules.
     *
     * @return string|null
     */
    public function getSlug(): ?string
    {
        return $this->slug;
    }
    /**
     * The name of this client in hearth.yaml and in claim rules.
     *
     * @param string|null $slug
     *
     * @return self
     */
    public function setSlug(?string $slug): self
    {
        $this->initialized['slug'] = true;
        $this->slug = $slug;
        return $this;
    }
    /**
     * The scopes this client may ask for. Empty means no limit of its own.
     *
     * @return list<string>|null
     */
    public function getDeclaredScopes(): ?array
    {
        return $this->declaredScopes;
    }
    /**
     * The scopes this client may ask for. Empty means no limit of its own.
     *
     * @param list<string>|null $declaredScopes
     *
     * @return self
     */
    public function setDeclaredScopes(?array $declaredScopes): self
    {
        $this->initialized['declaredScopes'] = true;
        $this->declaredScopes = $declaredScopes;
        return $this;
    }
    public function definedProperties(): array
    {
        return ['clientId' => ['client_id', 'getClientId', 'setClientId'], 'clientName' => ['client_name', 'getClientName', 'setClientName'], 'redirectUris' => ['redirect_uris', 'getRedirectUris', 'setRedirectUris'], 'createdAt' => ['created_at', 'getCreatedAt', 'setCreatedAt'], 'isConfidential' => ['is_confidential', 'getIsConfidential', 'setIsConfidential'], 'grantTypes' => ['grant_types', 'getGrantTypes', 'setGrantTypes'], 'accessTokenAuthorization' => ['access_token_authorization', 'getAccessTokenAuthorization', 'setAccessTokenAuthorization'], 'idTokenSignedResponseAlg' => ['id_token_signed_response_alg', 'getIdTokenSignedResponseAlg', 'setIdTokenSignedResponseAlg'], 'clientSecret' => ['client_secret', 'getClientSecret', 'setClientSecret'], 'dpopBoundAccessTokens' => ['dpop_bound_access_tokens', 'getDpopBoundAccessTokens', 'setDpopBoundAccessTokens'], 'requirePkce' => ['require_pkce', 'getRequirePkce', 'setRequirePkce'], 'trustLevel' => ['trust_level', 'getTrustLevel', 'setTrustLevel'], 'requireConsent' => ['require_consent', 'getRequireConsent', 'setRequireConsent'], 'backchannelLogoutUri' => ['backchannel_logout_uri', 'getBackchannelLogoutUri', 'setBackchannelLogoutUri'], 'frontchannelLogoutUri' => ['frontchannel_logout_uri', 'getFrontchannelLogoutUri', 'setFrontchannelLogoutUri'], 'postLogoutRedirectUris' => ['post_logout_redirect_uris', 'getPostLogoutRedirectUris', 'setPostLogoutRedirectUris'], 'slug' => ['slug', 'getSlug', 'setSlug'], 'declaredScopes' => ['declared_scopes', 'getDeclaredScopes', 'setDeclaredScopes']];
    }
}