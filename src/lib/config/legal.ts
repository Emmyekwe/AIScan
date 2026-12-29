import "server-only";

/**
 * Who runs this deployment and how people reach them. Shown on the Privacy
 * Policy and Terms pages; set these in the host's environment variables.
 */
export function legalConfig() {
  return {
    /** The person or company responsible for the service (the "data controller"). */
    operator: process.env.LEGAL_OPERATOR_NAME?.trim() || "emmyekwe",
    /** Address for privacy requests, abuse reports and legal notices. LEGAL_CONTACT_EMAIL overrides it. */
    contactEmail: process.env.LEGAL_CONTACT_EMAIL?.trim() || "emmyekwe@gmail.com",
    /** Optional: the country whose law governs the Terms, e.g. "Nigeria". Omitted from the Terms when unset. */
    jurisdiction: process.env.LEGAL_JURISDICTION?.trim() || null,
    /** Date the current versions of both documents took effect. Change it whenever their content changes. */
    effectiveDate: "29 December 2026",
  };
}
