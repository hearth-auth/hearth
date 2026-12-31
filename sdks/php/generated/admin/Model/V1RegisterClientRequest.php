<?php

namespace Hearth\Generated\Admin\Model;

use Hearth\Generated\Admin\Runtime\AdditionalAndPatternProperties;
use Hearth\Generated\Admin\Runtime\AdditionalPropertiesInterface;
class V1RegisterClientRequest implements AdditionalPropertiesInterface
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
     * Refused. The server makes the secret and returns it once
     *
     * @var string|null
     */
    protected $clientSecret;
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
     * JWS algorithm for this client's ID tokens (OIDC Dynamic Client
     * Registration 1.0 s2): "RS256" or "EdDSA"; anything else is rejected.
     * Omitted means RS256 on the dynamic registration path (the OIDC default)
     * and EdDSA on the authenticated admin path. Only ID tokens are affected;
     * access and refresh tokens are always EdDSA.
     *
     * @var string|null
     */
    protected $idTokenSignedResponseAlg;
    /**
     * How the client authenticates at the token endpoint (RFC 7591 s2):
     * "client_secret_basic", "client_secret_post", "private_key_jwt" or "none".
     * On the authenticated admin create paths (POST /admin/applications,
     * POST /clients, gRPC CreateApplication and RegisterClient) a
     * "client_secret_*" value creates a confidential client whose secret Hearth
     * generates (256 bits from the OS CSPRNG) and returns exactly once, in the
     * response's client_secret. Only a hash is stored. "private_key_jwt"
     * requires jwks. Omitted or "none" registers a public client (or a
     * private_key_jwt client when jwks is given).
     *
     * @var string|null
     */
    protected $tokenEndpointAuthMethod;
    /**
     * @var list<string>|null
     */
    protected $responseTypes;
    /**
     * The public keys (JSON Web Key Set) for `private_key_jwt`
     *
     * @var array<string, mixed>|null
     */
    protected $jwks;
    /**
     * Recorded, but not fetched. `private_key_jwt` needs `jwks`
     *
     * @var string|null
     */
    protected $jwksUri;
    /**
     * @var bool|null
     */
    protected $dpopBoundAccessTokens;
    /**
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
     * Refused. The server makes the secret and returns it once
     *
     * @return string|null
     */
    public function getClientSecret(): ?string
    {
        return $this->clientSecret;
    }
    /**
     * Refused. The server makes the secret and returns it once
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
     * JWS algorithm for this client's ID tokens (OIDC Dynamic Client
     * Registration 1.0 s2): "RS256" or "EdDSA"; anything else is rejected.
     * Omitted means RS256 on the dynamic registration path (the OIDC default)
     * and EdDSA on the authenticated admin path. Only ID tokens are affected;
     * access and refresh tokens are always EdDSA.
     *
     * @return string|null
     */
    public function getIdTokenSignedResponseAlg(): ?string
    {
        return $this->idTokenSignedResponseAlg;
    }
    /**
    * JWS algorithm for this client's ID tokens (OIDC Dynamic Client
    Registration 1.0 s2): "RS256" or "EdDSA"; anything else is rejected.
    Omitted means RS256 on the dynamic registration path (the OIDC default)
    and EdDSA on the authenticated admin path. Only ID tokens are affected;
    access and refresh tokens are always EdDSA.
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
     * How the client authenticates at the token endpoint (RFC 7591 s2):
     * "client_secret_basic", "client_secret_post", "private_key_jwt" or "none".
     * On the authenticated admin create paths (POST /admin/applications,
     * POST /clients, gRPC CreateApplication and RegisterClient) a
     * "client_secret_*" value creates a confidential client whose secret Hearth
     * generates (256 bits from the OS CSPRNG) and returns exactly once, in the
     * response's client_secret. Only a hash is stored. "private_key_jwt"
     * requires jwks. Omitted or "none" registers a public client (or a
     * private_key_jwt client when jwks is given).
     *
     * @return string|null
     */
    public function getTokenEndpointAuthMethod(): ?string
    {
        return $this->tokenEndpointAuthMethod;
    }
    /**
    * How the client authenticates at the token endpoint (RFC 7591 s2):
    "client_secret_basic", "client_secret_post", "private_key_jwt" or "none".
    On the authenticated admin create paths (POST /admin/applications,
    POST /clients, gRPC CreateApplication and RegisterClient) a
    "client_secret_*" value creates a confidential client whose secret Hearth
    generates (256 bits from the OS CSPRNG) and returns exactly once, in the
    response's client_secret. Only a hash is stored. "private_key_jwt"
    requires jwks. Omitted or "none" registers a public client (or a
    private_key_jwt client when jwks is given).
    *
    * @param string|null $tokenEndpointAuthMethod
    *
    * @return self
    */
    public function setTokenEndpointAuthMethod(?string $tokenEndpointAuthMethod): self
    {
        $this->initialized['tokenEndpointAuthMethod'] = true;
        $this->tokenEndpointAuthMethod = $tokenEndpointAuthMethod;
        return $this;
    }
    /**
     * @return list<string>|null
     */
    public function getResponseTypes(): ?array
    {
        return $this->responseTypes;
    }
    /**
     * @param list<string>|null $responseTypes
     *
     * @return self
     */
    public function setResponseTypes(?array $responseTypes): self
    {
        $this->initialized['responseTypes'] = true;
        $this->responseTypes = $responseTypes;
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
     * Recorded, but not fetched. `private_key_jwt` needs `jwks`
     *
     * @return string|null
     */
    public function getJwksUri(): ?string
    {
        return $this->jwksUri;
    }
    /**
     * Recorded, but not fetched. `private_key_jwt` needs `jwks`
     *
     * @param string|null $jwksUri
     *
     * @return self
     */
    public function setJwksUri(?string $jwksUri): self
    {
        $this->initialized['jwksUri'] = true;
        $this->jwksUri = $jwksUri;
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
    public function definedProperties(): array
    {
        return ['clientName' => ['client_name', 'getClientName', 'setClientName'], 'redirectUris' => ['redirect_uris', 'getRedirectUris', 'setRedirectUris'], 'clientSecret' => ['client_secret', 'getClientSecret', 'setClientSecret'], 'grantTypes' => ['grant_types', 'getGrantTypes', 'setGrantTypes'], 'accessTokenAuthorization' => ['access_token_authorization', 'getAccessTokenAuthorization', 'setAccessTokenAuthorization'], 'trustLevel' => ['trust_level', 'getTrustLevel', 'setTrustLevel'], 'idTokenSignedResponseAlg' => ['id_token_signed_response_alg', 'getIdTokenSignedResponseAlg', 'setIdTokenSignedResponseAlg'], 'tokenEndpointAuthMethod' => ['token_endpoint_auth_method', 'getTokenEndpointAuthMethod', 'setTokenEndpointAuthMethod'], 'responseTypes' => ['response_types', 'getResponseTypes', 'setResponseTypes'], 'jwks' => ['jwks', 'getJwks', 'setJwks'], 'jwksUri' => ['jwks_uri', 'getJwksUri', 'setJwksUri'], 'dpopBoundAccessTokens' => ['dpop_bound_access_tokens', 'getDpopBoundAccessTokens', 'setDpopBoundAccessTokens'], 'requirePkce' => ['require_pkce', 'getRequirePkce', 'setRequirePkce']];
    }
}