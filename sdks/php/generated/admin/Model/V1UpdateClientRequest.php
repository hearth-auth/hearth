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
     * The public keys (JSON Web Key Set) for `private_key_jwt`
     *
     * @var array<string, mixed>|null
     */
    protected $jwks;
    /**
     * @var bool|null
     */
    protected $dpopBoundAccessTokens;
    /**
     * @var bool|null
     */
    protected $requirePkce;
    /**
     * @var bool|null
     */
    protected $requireConsent;
    /**
     * @var bool|null
     */
    protected $mfaRequired;
    /**
     * @var list<string>|null
     */
    protected $corsOrigins;
    /**
     * @var list<string>|null
     */
    protected $postLogoutRedirectUris;
    /**
     * @var string|null
     */
    protected $backchannelLogoutUri;
    /**
     * @var string|null
     */
    protected $frontchannelLogoutUri;
    /**
     * The clients that may exchange a token of this client
     *
     * @var list<string>|null
     */
    protected $tokenExchangeClients;
    /**
     * @var string|null
     */
    protected $assertionPublicKey;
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
     * The public keys (JSON Web Key Set) for `private_key_jwt`
     *
     * @return array<string, mixed>|null
     */
    public function getJwks(): ?iterable
    {
        return $this->jwks;
    }
    /**
     * The public keys (JSON Web Key Set) for `private_key_jwt`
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
     * @return bool|null
     */
    public function getDpopBoundAccessTokens(): ?bool
    {
        return $this->dpopBoundAccessTokens;
    }
    /**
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
     * @return bool|null
     */
    public function getRequirePkce(): ?bool
    {
        return $this->requirePkce;
    }
    /**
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
     * @return bool|null
     */
    public function getRequireConsent(): ?bool
    {
        return $this->requireConsent;
    }
    /**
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
     * @return bool|null
     */
    public function getMfaRequired(): ?bool
    {
        return $this->mfaRequired;
    }
    /**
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
     * @return list<string>|null
     */
    public function getCorsOrigins(): ?array
    {
        return $this->corsOrigins;
    }
    /**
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
     * @return list<string>|null
     */
    public function getPostLogoutRedirectUris(): ?array
    {
        return $this->postLogoutRedirectUris;
    }
    /**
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
     * @return string|null
     */
    public function getBackchannelLogoutUri(): ?string
    {
        return $this->backchannelLogoutUri;
    }
    /**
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
     * @return string|null
     */
    public function getFrontchannelLogoutUri(): ?string
    {
        return $this->frontchannelLogoutUri;
    }
    /**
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
     * @return string|null
     */
    public function getAssertionPublicKey(): ?string
    {
        return $this->assertionPublicKey;
    }
    /**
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
    public function definedProperties(): array
    {
        return ['clientName' => ['client_name', 'getClientName', 'setClientName'], 'redirectUris' => ['redirect_uris', 'getRedirectUris', 'setRedirectUris'], 'grantTypes' => ['grant_types', 'getGrantTypes', 'setGrantTypes'], 'accessTokenAuthorization' => ['access_token_authorization', 'getAccessTokenAuthorization', 'setAccessTokenAuthorization'], 'trustLevel' => ['trust_level', 'getTrustLevel', 'setTrustLevel'], 'idTokenSignedResponseAlg' => ['id_token_signed_response_alg', 'getIdTokenSignedResponseAlg', 'setIdTokenSignedResponseAlg'], 'jwks' => ['jwks', 'getJwks', 'setJwks'], 'dpopBoundAccessTokens' => ['dpop_bound_access_tokens', 'getDpopBoundAccessTokens', 'setDpopBoundAccessTokens'], 'requirePkce' => ['require_pkce', 'getRequirePkce', 'setRequirePkce'], 'requireConsent' => ['require_consent', 'getRequireConsent', 'setRequireConsent'], 'mfaRequired' => ['mfa_required', 'getMfaRequired', 'setMfaRequired'], 'corsOrigins' => ['cors_origins', 'getCorsOrigins', 'setCorsOrigins'], 'postLogoutRedirectUris' => ['post_logout_redirect_uris', 'getPostLogoutRedirectUris', 'setPostLogoutRedirectUris'], 'backchannelLogoutUri' => ['backchannel_logout_uri', 'getBackchannelLogoutUri', 'setBackchannelLogoutUri'], 'frontchannelLogoutUri' => ['frontchannel_logout_uri', 'getFrontchannelLogoutUri', 'setFrontchannelLogoutUri'], 'tokenExchangeClients' => ['token_exchange_clients', 'getTokenExchangeClients', 'setTokenExchangeClients'], 'assertionPublicKey' => ['assertion_public_key', 'getAssertionPublicKey', 'setAssertionPublicKey']];
    }
}