<?php

namespace Hearth\Generated\Admin\Model;

use Hearth\Generated\Admin\Runtime\AdditionalAndPatternProperties;
use Hearth\Generated\Admin\Runtime\AdditionalPropertiesInterface;
class V1UpdateClientRequest implements AdditionalPropertiesInterface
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
    protected $clientName;
    /**
     * @var list<string>|null
     */
    protected $redirectUris;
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
     * ID-token signing algorithm: "RS256" or "EdDSA". Omit to leave unchanged.
     *
     * @var string|null
     */
    protected $idTokenSignedResponseAlg;
    /**
     * Where Hearth sends a logout token when a session of this client ends. Null removes it.
     *
     * @var string|null
     */
    protected $backchannelLogoutUri;
    /**
     * The page of this client that Hearth loads in the browser at sign-out. Null removes it.
     *
     * @var string|null
     */
    protected $frontchannelLogoutUri;
    /**
     * The addresses this client may send a user to after sign-out
     *
     * @var list<string>|null
     */
    protected $postLogoutRedirectUris;
    /**
     * The clients that may exchange a token of this client
     *
     * @var list<string>|null
     */
    protected $tokenExchangeClients;
    /**
     * Whether a user is asked for consent before this client gets a token
     *
     * @var bool|null
     */
    protected $requireConsent;
    /**
     * Whether a sign-in to this client needs a second factor
     *
     * @var bool|null
     */
    protected $mfaRequired;
    /**
     * The web origins that may call Hearth from a browser for this client
     *
     * @var list<string>|null
     */
    protected $corsOrigins;
    /**
     * The Ed25519 public key (base64url) for `private_key_jwt`. Null removes it.
     *
     * @var string|null
     */
    protected $assertionPublicKey;
    /**
     * A JSON Web Key Set for `private_key_jwt`. Null removes it.
     *
     * @var array<string, mixed>|null
     */
    protected $jwks;
    /**
     * Whether every token of this client must be bound to a DPoP key
     *
     * @var bool|null
     */
    protected $dpopBoundAccessTokens;
    /**
     * Whether an authorization request must carry a PKCE S256 challenge
     *
     * @var bool|null
     */
    protected $requirePkce;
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
     * ID-token signing algorithm: "RS256" or "EdDSA". Omit to leave unchanged.
     *
     * @return string|null
     */
    public function getIdTokenSignedResponseAlg(): ?string
    {
        return $this->idTokenSignedResponseAlg;
    }
    /**
     * ID-token signing algorithm: "RS256" or "EdDSA". Omit to leave unchanged.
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
     * Where Hearth sends a logout token when a session of this client ends. Null removes it.
     *
     * @return string|null
     */
    public function getBackchannelLogoutUri(): ?string
    {
        return $this->backchannelLogoutUri;
    }
    /**
     * Where Hearth sends a logout token when a session of this client ends. Null removes it.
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
     * The page of this client that Hearth loads in the browser at sign-out. Null removes it.
     *
     * @return string|null
     */
    public function getFrontchannelLogoutUri(): ?string
    {
        return $this->frontchannelLogoutUri;
    }
    /**
     * The page of this client that Hearth loads in the browser at sign-out. Null removes it.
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
     * The addresses this client may send a user to after sign-out
     *
     * @return list<string>|null
     */
    public function getPostLogoutRedirectUris(): ?array
    {
        return $this->postLogoutRedirectUris;
    }
    /**
     * The addresses this client may send a user to after sign-out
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
     * The clients that may exchange a token of this client
     *
     * @return list<string>|null
     */
    public function getTokenExchangeClients(): ?array
    {
        return $this->tokenExchangeClients;
    }
    /**
     * The clients that may exchange a token of this client
     *
     * @param list<string>|null $tokenExchangeClients
     *
     * @return self
     */
    public function setTokenExchangeClients(?array $tokenExchangeClients): self
    {
        $this->initialized['tokenExchangeClients'] = true;
        $this->tokenExchangeClients = $tokenExchangeClients;
        return $this;
    }
    /**
     * Whether a user is asked for consent before this client gets a token
     *
     * @return bool|null
     */
    public function getRequireConsent(): ?bool
    {
        return $this->requireConsent;
    }
    /**
     * Whether a user is asked for consent before this client gets a token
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
     * Whether a sign-in to this client needs a second factor
     *
     * @return bool|null
     */
    public function getMfaRequired(): ?bool
    {
        return $this->mfaRequired;
    }
    /**
     * Whether a sign-in to this client needs a second factor
     *
     * @param bool|null $mfaRequired
     *
     * @return self
     */
    public function setMfaRequired(?bool $mfaRequired): self
    {
        $this->initialized['mfaRequired'] = true;
        $this->mfaRequired = $mfaRequired;
        return $this;
    }
    /**
     * The web origins that may call Hearth from a browser for this client
     *
     * @return list<string>|null
     */
    public function getCorsOrigins(): ?array
    {
        return $this->corsOrigins;
    }
    /**
     * The web origins that may call Hearth from a browser for this client
     *
     * @param list<string>|null $corsOrigins
     *
     * @return self
     */
    public function setCorsOrigins(?array $corsOrigins): self
    {
        $this->initialized['corsOrigins'] = true;
        $this->corsOrigins = $corsOrigins;
        return $this;
    }
    /**
     * The Ed25519 public key (base64url) for `private_key_jwt`. Null removes it.
     *
     * @return string|null
     */
    public function getAssertionPublicKey(): ?string
    {
        return $this->assertionPublicKey;
    }
    /**
     * The Ed25519 public key (base64url) for `private_key_jwt`. Null removes it.
     *
     * @param string|null $assertionPublicKey
     *
     * @return self
     */
    public function setAssertionPublicKey(?string $assertionPublicKey): self
    {
        $this->initialized['assertionPublicKey'] = true;
        $this->assertionPublicKey = $assertionPublicKey;
        return $this;
    }
    /**
     * A JSON Web Key Set for `private_key_jwt`. Null removes it.
     *
     * @return array<string, mixed>|null
     */
    public function getJwks(): ?iterable
    {
        return $this->jwks;
    }
    /**
     * A JSON Web Key Set for `private_key_jwt`. Null removes it.
     *
     * @param array<string, mixed>|null $jwks
     *
     * @return self
     */
    public function setJwks(?iterable $jwks): self
    {
        $this->initialized['jwks'] = true;
        $this->jwks = $jwks;
        return $this;
    }
    /**
     * Whether every token of this client must be bound to a DPoP key
     *
     * @return bool|null
     */
    public function getDpopBoundAccessTokens(): ?bool
    {
        return $this->dpopBoundAccessTokens;
    }
    /**
     * Whether every token of this client must be bound to a DPoP key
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
     * Whether an authorization request must carry a PKCE S256 challenge
     *
     * @return bool|null
     */
    public function getRequirePkce(): ?bool
    {
        return $this->requirePkce;
    }
    /**
     * Whether an authorization request must carry a PKCE S256 challenge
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
    public function definedProperties(): array
    {
        return ['clientName' => ['client_name', 'getClientName', 'setClientName'], 'redirectUris' => ['redirect_uris', 'getRedirectUris', 'setRedirectUris'], 'grantTypes' => ['grant_types', 'getGrantTypes', 'setGrantTypes'], 'accessTokenAuthorization' => ['access_token_authorization', 'getAccessTokenAuthorization', 'setAccessTokenAuthorization'], 'trustLevel' => ['trust_level', 'getTrustLevel', 'setTrustLevel'], 'idTokenSignedResponseAlg' => ['id_token_signed_response_alg', 'getIdTokenSignedResponseAlg', 'setIdTokenSignedResponseAlg'], 'backchannelLogoutUri' => ['backchannel_logout_uri', 'getBackchannelLogoutUri', 'setBackchannelLogoutUri'], 'frontchannelLogoutUri' => ['frontchannel_logout_uri', 'getFrontchannelLogoutUri', 'setFrontchannelLogoutUri'], 'postLogoutRedirectUris' => ['post_logout_redirect_uris', 'getPostLogoutRedirectUris', 'setPostLogoutRedirectUris'], 'tokenExchangeClients' => ['token_exchange_clients', 'getTokenExchangeClients', 'setTokenExchangeClients'], 'requireConsent' => ['require_consent', 'getRequireConsent', 'setRequireConsent'], 'mfaRequired' => ['mfa_required', 'getMfaRequired', 'setMfaRequired'], 'corsOrigins' => ['cors_origins', 'getCorsOrigins', 'setCorsOrigins'], 'assertionPublicKey' => ['assertion_public_key', 'getAssertionPublicKey', 'setAssertionPublicKey'], 'jwks' => ['jwks', 'getJwks', 'setJwks'], 'dpopBoundAccessTokens' => ['dpop_bound_access_tokens', 'getDpopBoundAccessTokens', 'setDpopBoundAccessTokens'], 'requirePkce' => ['require_pkce', 'getRequirePkce', 'setRequirePkce']];
    }
}