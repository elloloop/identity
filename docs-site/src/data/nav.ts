// Single source of truth for the documentation nav. Used by:
//   - the sidebar (rendered in DocsLayout)
//   - breadcrumbs
//   - prev/next links at the bottom of every page
//
// Keep `href` paths in sync with the file paths under src/pages/.

export interface NavItem {
  label: string;
  href: string;
}

export interface NavSection {
  title: string;
  items: NavItem[];
}

export const BASE = "/identity";

export const sidebarSections: NavSection[] = [
  {
    title: "Getting Started",
    items: [
      { label: "Introduction", href: `${BASE}/` },
      { label: "What is Identity", href: `${BASE}/docs/introduction` },
      { label: "Quick Start", href: `${BASE}/docs/quickstart` },
    ],
  },
  {
    title: "Concepts",
    items: [
      { label: "Architecture", href: `${BASE}/docs/concepts/architecture` },
      { label: "Auth Model", href: `${BASE}/docs/concepts/auth-model` },
      { label: "Sessions", href: `${BASE}/docs/concepts/sessions` },
      { label: "Multi-Tenancy", href: `${BASE}/docs/concepts/multi-tenancy` },
    ],
  },
  {
    title: "Installation",
    items: [
      { label: "Docker", href: `${BASE}/docs/installation/docker` },
      { label: "Database & Migrations", href: `${BASE}/docs/installation/database-migrations` },
      { label: "Configuration", href: `${BASE}/docs/installation/configuration` },
      { label: "JWT Keys", href: `${BASE}/docs/installation/jwt-keys` },
    ],
  },
  {
    title: "Authentication",
    items: [
      { label: "Signing In", href: `${BASE}/docs/auth/signing-in` },
      { label: "Password", href: `${BASE}/docs/auth/password` },
      { label: "Passwordless (Mailed Code and Link)", href: `${BASE}/docs/auth/passwordless` },
      { label: "Recovery Emails", href: `${BASE}/docs/auth/recovery-emails` },
      { label: "Invitations", href: `${BASE}/docs/auth/invitations` },
      { label: "OAuth", href: `${BASE}/docs/auth/oauth` },
      { label: "Single Sign-On (OpenID Connect)", href: `${BASE}/docs/auth/single-sign-on` },
      { label: "Non-Human Identities", href: `${BASE}/docs/auth/non-human-identities` },
      { label: "Programs", href: `${BASE}/docs/auth/programs` },
      { label: "Writing a Program or a Service", href: `${BASE}/docs/auth/writing-a-program` },
      { label: "Passkey", href: `${BASE}/docs/auth/passkey` },
      { label: "TOTP (2FA)", href: `${BASE}/docs/auth/totp` },
      { label: "Phone Numbers", href: `${BASE}/docs/auth/phone-verification` },
      { label: "Identity Verification (KYC)", href: `${BASE}/docs/auth/identity-verification` },
      { label: "Client Assurance (Attestation)", href: `${BASE}/docs/auth/assurance` },
      { label: "Anonymous Identity", href: `${BASE}/docs/auth/anonymous` },
    ],
  },
  {
    title: "Accounts",
    items: [
      { label: "Ways In", href: `${BASE}/docs/users/ways-in` },
      { label: "Attached Logins", href: `${BASE}/docs/users/attached-logins` },
      { label: "App Passwords", href: `${BASE}/docs/auth/app-passwords` },
      { label: "User Management", href: `${BASE}/docs/users/management` },
      { label: "Managed Minor Accounts", href: `${BASE}/docs/users/managed-minors` },
      { label: "Account Kinds and Addresses", href: `${BASE}/docs/users/account-addresses` },
      { label: "Merging Accounts", href: `${BASE}/docs/users/merging-accounts` },
      { label: "Account Classification", href: `${BASE}/docs/users/account-classification` },
      { label: "Non-Human Identities", href: `${BASE}/docs/users/non-human-identities` },
      { label: "Directory Lookup for Services", href: `${BASE}/docs/users/directory-lookup` },
    ],
  },
  {
    title: "Tenants",
    items: [
      { label: "The Rule of a Tenant", href: `${BASE}/docs/tenants/rule` },
      { label: "Sign-In Connections", href: `${BASE}/docs/tenants/sign-in-connections` },
      { label: "Members", href: `${BASE}/docs/tenants/members` },
      { label: "SCIM Provisioning", href: `${BASE}/docs/operations/scim` },
    ],
  },
  {
    title: "API Reference",
    items: [
      { label: "API Reference (OpenAPI)", href: `${BASE}/docs/api-reference/rest` },
      { label: "Proto Reference", href: `${BASE}/docs/api-reference/proto` },
      { label: "gRPC Services", href: `${BASE}/docs/api-reference/grpc` },
    ],
  },
  {
    title: "Operations",
    items: [
      { label: "Platform Admins", href: `${BASE}/docs/operations/platform-admins` },
      { label: "Project Console", href: `${BASE}/docs/operations/project-console` },
      { label: "Configuration API", href: `${BASE}/docs/operations/configuration-api` },
      { label: "Messages", href: `${BASE}/docs/operations/messages` },
      { label: "Looks", href: `${BASE}/docs/operations/looks` },
      { label: "Audit Logging", href: `${BASE}/docs/operations/audit-logging` },
      { label: "Observability", href: `${BASE}/docs/operations/observability` },
      { label: "Password Toggle Rollout", href: `${BASE}/docs/operations/password-toggle-rollout` },
    ],
  },
  {
    title: "Deployment",
    items: [
      { label: "GitHub Actions", href: `${BASE}/docs/deployment/github-actions` },
      { label: "Kubernetes", href: `${BASE}/docs/deployment/kubernetes` },
      { label: "A Gate for Tools", href: `${BASE}/docs/deployment/gate` },
    ],
  },
  {
    title: "Examples",
    items: [
      { label: "Multi-App SSO", href: `${BASE}/docs/examples/multi-app-sso` },
      { label: "Passwordless Onboarding", href: `${BASE}/docs/examples/passwordless-onboarding` },
      { label: "Key Rotation", href: `${BASE}/docs/examples/key-rotation` },
    ],
  },
];

// Flat ordered list with section labels — drives breadcrumbs and prev/next.
export interface FlatNavItem extends NavItem {
  section: string;
}

export const flatNav: FlatNavItem[] = sidebarSections.flatMap((section) =>
  section.items.map((item) => ({ ...item, section: section.title })),
);

// Normalize a path to match how `href` is defined above (strip trailing slash,
// keep root as just the BASE).
function normalize(p: string): string {
  if (!p) return p;
  if (p === BASE || p === `${BASE}/`) return `${BASE}/`;
  return p.replace(/\/+$/, "");
}

export function findCurrent(currentPath: string): FlatNavItem | undefined {
  const target = normalize(currentPath);
  return flatNav.find(
    (item) => normalize(item.href) === target || item.href === target,
  );
}

export function findPrevNext(currentPath: string): {
  prev?: FlatNavItem;
  next?: FlatNavItem;
} {
  const target = normalize(currentPath);
  const idx = flatNav.findIndex(
    (item) => normalize(item.href) === target || item.href === target,
  );
  if (idx === -1) return {};
  return {
    prev: idx > 0 ? flatNav[idx - 1] : undefined,
    next: idx < flatNav.length - 1 ? flatNav[idx + 1] : undefined,
  };
}

export function buildBreadcrumbs(
  currentPath: string,
): { label: string; href?: string }[] {
  const current = findCurrent(currentPath);
  const docsRoot = { label: "Docs", href: `${BASE}/` };
  if (!current) return [docsRoot];
  // Root introduction page — just "Docs".
  if (current.href === `${BASE}/`) return [docsRoot];
  return [
    docsRoot,
    { label: current.section },
    { label: current.label },
  ];
}
