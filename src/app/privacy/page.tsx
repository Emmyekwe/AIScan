import type { Metadata } from "next";
import Link from "next/link";
import { ContactLine, LegalSection, LegalTable } from "@/components/LegalDoc";
import { PageHero } from "@/components/PageHero";
import { legalConfig } from "@/lib/config/legal";
import { scanRetentionDays } from "@/lib/scans/retention";

export const metadata: Metadata = {
  title: "Privacy Policy",
  description: "What ScanAI collects, what it never keeps, how long reports are kept and how to delete them.",
};

export default function PrivacyPage() {
  const { operator, contactEmail, effectiveDate } = legalConfig();
  const days = scanRetentionDays();
  const contact = <ContactLine email={contactEmail} />;

  return (
    <div className="space-y-10">
      <PageHero
        title="Privacy Policy"
        lead={
          <p>
            Effective {effectiveDate}. In short: we never keep copies of your website, scripts or code, scan reports are deleted after {days} days, and you can
            delete everything yourself at any time.
          </p>
        }
      />

      <div className="max-w-3xl space-y-10">
        <section aria-labelledby="summary-h" className="panel border-l-2 border-l-ok p-6">
          <h2 id="summary-h" className="text-base font-semibold">
            The short version
          </h2>
          <ul className="mt-3 list-disc space-y-2 pl-5 text-[15px] leading-relaxed text-ink-2">
            <li>
              <strong className="text-ink">We do not store your website, its pages, its scripts or your source code.</strong> Pages are read, checked in memory and
              discarded. Pasted code is never written to disk: we keep only a fingerprint (a SHA-256 hash) and its size.
            </li>
            <li>
              <strong className="text-ink">We keep the scan report</strong> (the address you scanned and what was found, with passwords, keys and tokens masked) so
              you can return to it. Only you, and the service&rsquo;s administrators when handling abuse, can see it.
            </li>
            <li>
              <strong className="text-ink">Reports are deleted automatically after {days} days,</strong> or immediately when you delete them or your account.
            </li>
            <li>We do not sell your data, share it for advertising, or use it to train AI models.</li>
            <li>We use one cookie, which keeps you signed in. No tracking or advertising cookies.</li>
          </ul>
        </section>

        <LegalSection id="who" title="1. Who we are">
          <p>
            ScanAI is run by <strong>{operator}</strong> (&ldquo;we&rdquo;, &ldquo;us&rdquo;), who is responsible for your personal data under this policy (the
            &ldquo;data controller&rdquo;). Contact us about anything in this policy at {contact}.
          </p>
        </LegalSection>

        <LegalSection id="collect" title="2. What we collect, and why">
          <LegalTable
            head={["Data", "Why we need it", "How long we keep it"]}
            rows={[
              [
                "Your email address and a one-way hash of your password (never the password itself)",
                "To create your account and sign you in",
                "Until you delete your account",
              ],
              ["Date of your last sign-in; your role (user or admin)", "Account security and access control", "Until you delete your account"],
              ["A sign-in session (a random token, stored only as a hash)", "To keep you signed in", "14 days, or until you sign out"],
              [
                <>
                  Scan reports: the address or file name scanned, the findings (short evidence snippets with secrets masked), the risk score and your checklist
                  progress
                </>,
                "To show you the results and let you track fixes",
                <>
                  <strong>{days} days</strong>, or until you delete the report or your account
                </>,
              ],
              [
                "Ownership verifications: the website address and the verification token you published",
                "To unlock checks that only a site's owner may run",
                "Until you delete your account (a verification stops counting after 30 days)",
              ],
              [
                "Rate-limit counters, keyed by a salted hash of your account or network address",
                "To stop abuse and protect the sites being scanned",
                "About two minutes",
              ],
              [
                "Records of administrator actions (for example, suspending an account), which can include the affected account's email or a scan's address",
                "Security and accountability",
                "Kept as a security record",
              ],
              [
                "Technical request data (such as IP address and browser type) in our hosting provider's server logs",
                "Running and securing the service",
                "As set by the hosting provider, usually days to weeks",
              ],
            ]}
          />
          <p>
            <strong>What we never collect:</strong> the content of your web pages or scripts, your source code, your payment details (the service is free), or
            any data from your site&rsquo;s visitors.
          </p>
        </LegalSection>

        <LegalSection id="scanning" title="3. What happens when you scan a website">
          <ul>
            <li>
              A <strong>passive</strong> scan reads only what any web browser can see: the page, its response headers, its scripts from the same site, and
              publicly listed AI documents such as <code>/.well-known/ai-plugin.json</code>. It sends no attack payloads.
            </li>
            <li>
              Checks for exposed files (such as <code>/.env</code>, <code>/metrics</code> or <code>/admin</code>) and <strong>active</strong> checks run only on
              sites whose ownership you have proved by publishing a token on the site or in its DNS. Active checks send a small, fixed number of requests (at most
              10 to any one endpoint).
            </li>
            <li>Our requests identify themselves with the user agent <code>ScanAI/0.1 (+passive security scanner)</code>, never send cookies or logins, and stop at strict size and time limits.</li>
            <li>
              Before anything is saved, passwords, API keys, tokens and similar secrets found during the scan are masked, leaving at most the first four
              characters.
            </li>
          </ul>
          <p>
            <strong>If you run a website that someone scanned with ScanAI</strong> and want to ask about it or object to it, contact us at {contact}. We will
            look into it and, where appropriate, delete the related reports and block further scans of your site.
          </p>
        </LegalSection>

        <LegalSection id="legal-basis" title="4. Our legal basis">
          <p>Where laws such as the EU and UK GDPR or Nigeria&rsquo;s Data Protection Act 2023 apply, we rely on:</p>
          <ul>
            <li>
              <strong>Contract:</strong> to provide the account and scans you asked for.
            </li>
            <li>
              <strong>Legitimate interests:</strong> to keep the service secure, prevent abuse and protect the websites being scanned.
            </li>
            <li>
              <strong>Legal obligation:</strong> where the law requires us to keep or disclose information.
            </li>
          </ul>
        </LegalSection>

        <LegalSection id="sharing" title="5. Who processes your data for us">
          <p>We share data only with providers that run the service on our behalf, under contracts that limit what they may do with it:</p>
          <ul>
            <li>
              <strong>Vercel</strong>: hosting and server logs.
            </li>
            <li>
              <strong>Prisma Postgres</strong>: the database that holds accounts and scan reports.
            </li>
            <li>
              <strong>Upstash</strong>: short-lived rate-limit counters (hashed identifiers only).
            </li>
            <li>
              <strong>Anthropic</strong>: only if you click to generate an optional AI summary on a results page. We then send the already-masked findings, never
              your email. Anthropic&rsquo;s commercial terms do not allow it to train models on this data.
            </li>
          </ul>
          <p>
            We disclose data to authorities only when the law requires it. These providers may process data outside your country, including in the United
            States. Where the law requires it, they rely on recognised safeguards such as Standard Contractual Clauses.
          </p>
        </LegalSection>

        <LegalSection id="rights" title="6. Your rights and choices">
          <p>Depending on where you live, you can ask to access, correct, export or delete your personal data, or object to how we use it. Most of this you can do yourself:</p>
          <ul>
            <li>
              <strong>Delete a report:</strong> use &ldquo;Delete report&rdquo; at the bottom of any results page.
            </li>
            <li>
              <strong>Delete your account:</strong> go to <Link href="/account">Account</Link> and choose &ldquo;Delete my account&rdquo;. This removes your
              email, password hash, reports and verifications immediately.
            </li>
            <li>
              <strong>Export a report:</strong> use &ldquo;Export Markdown&rdquo; or &ldquo;Export JSON&rdquo; on its results page.
            </li>
          </ul>
          <p>
            For anything else, contact us at {contact}. We reply within 30 days. You can also complain to your local data protection authority, for example the
            Nigeria Data Protection Commission, an EU or UK supervisory authority, or your state&rsquo;s attorney general.
          </p>
        </LegalSection>

        <LegalSection id="security" title="7. How we protect data">
          <ul>
            <li>All traffic is encrypted with HTTPS.</li>
            <li>Passwords are hashed with scrypt. Session tokens and the identifiers used for rate limiting are stored only as hashes.</li>
            <li>Secrets found during scans are masked before they are saved or logged.</li>
            <li>Each report is visible only to the account that created it and to the service&rsquo;s administrators.</li>
          </ul>
          <p>No system is perfectly secure. If we learn of a breach that affects your data, we will notify you and the authorities as the law requires.</p>
        </LegalSection>

        <LegalSection id="cookies" title="8. Cookies">
          <p>
            We set one cookie, <code>scanai_session</code>, which keeps you signed in. It is strictly necessary, so it does not need your consent. We use no
            analytics, advertising or third-party cookies.
          </p>
        </LegalSection>

        <LegalSection id="children" title="9. Age">
          <p>ScanAI is for people aged 18 or over. We do not knowingly collect data from children. If you think a child has created an account, contact us and we will delete it.</p>
        </LegalSection>

        <LegalSection id="changes" title="10. Changes to this policy">
          <p>
            If we change this policy, we will update the effective date above. If the change is significant, we will tell signed-in users before it takes effect.
          </p>
        </LegalSection>

        <p className="text-sm text-muted">
          See also the <Link href="/terms" className="font-medium text-accent underline underline-offset-2">Terms of Use and Disclaimer</Link>.
        </p>
      </div>
    </div>
  );
}
