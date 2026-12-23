import * as fs from 'fs';
import * as path from 'path';
import { createHash, createSign, randomBytes } from 'crypto';
import { inflateRawSync } from 'zlib';
import type { Page } from '@playwright/test';

const SSO_URL = 'https://idp.ui-federation.example/sso';
const ISSUER = 'https://idp.ui-federation.example/metadata';
const KEY = fs.readFileSync(path.join(__dirname, 'saml-idp-test-key.pem'), 'utf-8');

const SAML = 'urn:oasis:names:tc:SAML:2.0:assertion';
const SAMLP = 'urn:oasis:names:tc:SAML:2.0:protocol';
const C14N = 'http://www.w3.org/2001/10/xml-exc-c14n#';
const DSIG = 'http://www.w3.org/2000/09/xmldsig#';

const newId = () => `_${randomBytes(12).toString('hex')}`;

/** Every string below is written in canonical form, so it is signed as it stands. */
function signedResponse(request: string, email: string): string {
  const attribute = (name: string) => {
    const value = request.match(new RegExp(` ${name}="([^"]+)"`))?.[1];
    if (!value) throw new Error(`AuthnRequest without ${name}`);
    return value;
  };
  const acs = attribute('AssertionConsumerServiceURL');
  const requestId = attribute('ID');
  const audience = request.match(/<saml:Issuer[^>]*>([^<]+)</)?.[1];
  if (!audience) throw new Error('AuthnRequest without an issuer');
  const at = (seconds: number) => new Date(Date.now() + seconds * 1000).toISOString();
  const [id, now, until] = [newId(), at(0), at(300)];
  const start =
    `<samlp:Response xmlns:samlp="${SAMLP}" Destination="${acs}" ID="${id}" InResponseTo="${requestId}" IssueInstant="${now}" Version="2.0">` +
    `<saml:Issuer xmlns:saml="${SAML}">${ISSUER}</saml:Issuer>`;
  const rest =
    '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"></samlp:StatusCode></samlp:Status>' +
    `<saml:Assertion xmlns:saml="${SAML}" ID="${newId()}" IssueInstant="${now}" Version="2.0">` +
    `<saml:Issuer>${ISSUER}</saml:Issuer>` +
    `<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">${email}</saml:NameID>` +
    '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">' +
    `<saml:SubjectConfirmationData InResponseTo="${requestId}" NotOnOrAfter="${until}" Recipient="${acs}"></saml:SubjectConfirmationData>` +
    '</saml:SubjectConfirmation></saml:Subject>' +
    `<saml:Conditions NotBefore="${at(-60)}" NotOnOrAfter="${until}"><saml:AudienceRestriction>` +
    `<saml:Audience>${audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions>` +
    `<saml:AuthnStatement AuthnInstant="${now}" SessionIndex="${newId()}"><saml:AuthnContext>` +
    '<saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef>' +
    '</saml:AuthnContext></saml:AuthnStatement></saml:Assertion></samlp:Response>';
  const digest = createHash('sha256').update(start + rest).digest('base64');
  const signedInfo =
    `<ds:SignedInfo xmlns:ds="${DSIG}"><ds:CanonicalizationMethod Algorithm="${C14N}"></ds:CanonicalizationMethod>` +
    '<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></ds:SignatureMethod>' +
    `<ds:Reference URI="#${id}"><ds:Transforms>` +
    `<ds:Transform Algorithm="${DSIG}enveloped-signature"></ds:Transform><ds:Transform Algorithm="${C14N}"></ds:Transform>` +
    '</ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"></ds:DigestMethod>' +
    `<ds:DigestValue>${digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>`;
  const value = createSign('RSA-SHA256').update(signedInfo).sign(KEY, 'base64');
  const signature = `<ds:Signature xmlns:ds="${DSIG}">${signedInfo}<ds:SignatureValue>${value}</ds:SignatureValue></ds:Signature>`;
  return Buffer.from(start + signature + rest).toString('base64');
}

/**
 * Plays the provider of the realm `ui-federation` (tests/ui/hearth.yaml) in this
 * page: whoever is sent to it comes back signed in as `email`.
 */
export async function playProvider(page: Page, email: string): Promise<void> {
  // Playwright does not reliably intercept the target of a redirect, so a page goes there.
  await page.route('**/federation/begin**', async (route) => {
    const { location, 'set-cookie': cookie } = (await route.fetch({ maxRedirects: 0 })).headers();
    await route.fulfill({
      headers: { 'content-type': 'text/html', 'set-cookie': cookie },
      body: `<!doctype html><title>To the provider</title><script>location.replace(${JSON.stringify(location)})</script>`,
    });
  });
  await page.route(`${SSO_URL}**`, async (route) => {
    const query = new URL(route.request().url()).searchParams;
    const request = inflateRawSync(Buffer.from(query.get('SAMLRequest') ?? '', 'base64')).toString();
    const acs = request.match(/AssertionConsumerServiceURL="([^"]+)"/)?.[1];
    await route.fulfill({
      contentType: 'text/html',
      body:
        `<!doctype html><title>Provider</title><form method="post" action="${acs}">` +
        `<input type="hidden" name="SAMLResponse" value="${signedResponse(request, email)}">` +
        `<input type="hidden" name="RelayState" value="${query.get('RelayState')}">` +
        '<button>Back to the application</button></form>',
    });
  });
}
