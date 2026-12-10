// Domain-owned UI for authfederation. Only the authfederation agent edits files in this directory.
//
// Cross-domain consumers:
//  - auth-core sign-in page: FederatedSignIn, federationErrorMessage
//  - platform settings page: ScimSettingsSection, SamlServiceProviderSection
export {
  FederatedSignIn,
  signInSocial,
  usePublicAuthProviders,
  type PublicAuthProvider,
} from "./sign-in-federation";
export {
  ScimSettingsSection,
  SamlServiceProviderSection,
  ScimDomainsForm,
  ScimTokenForm,
  SamlServiceProviderDetails,
  useFederationSettings,
} from "./settings-sections";
export * from "./saml-paths";
