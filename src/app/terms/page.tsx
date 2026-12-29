import type { Metadata } from "next";
import Link from "next/link";
import { ContactLine, LegalSection } from "@/components/LegalDoc";
import { PageHero } from "@/components/PageHero";
import { legalConfig } from "@/lib/config/legal";

export const metadata: Metadata = {
  title: "Terms of Use and Disclaimer",
  description: "The rules for using ScanAI: scan only what you own or may test. Results come with no guarantee.",
};

export default function TermsPage() {
  const { operator, contactEmail, jurisdiction, effectiveDate } = legalConfig();
  const contact = <ContactLine email={contactEmail} />;

  return (
    <div className="space-y-10">
      <PageHero
        title="Terms of Use and Disclaimer"
        lead={<p>Effective {effectiveDate}. Please read these before you scan anything. Creating an account means you agree to them.</p>}
      />

      <div className="max-w-3xl space-y-10">
        <section aria-labelledby="rule-h" className="panel border-l-2 border-l-sev-critical p-6">
          <h2 id="rule-h" className="text-base font-semibold">
            The one rule that matters most
          </h2>
          <p className="mt-2 text-[15px] leading-relaxed text-ink-2">
            <strong className="text-ink">Only scan websites, applications and code that you own, or that you have written permission from the owner to test.</strong>{" "}
            In many countries, testing someone else&rsquo;s systems without permission is a crime, even when no harm is done. You are responsible for every scan
            you run.
          </p>
        </section>

        <LegalSection id="agreement" title="1. Agreement">
          <p>
            These terms are an agreement between you and <strong>{operator}</strong>, who runs ScanAI (&ldquo;we&rdquo;, &ldquo;us&rdquo;). By creating an
            account or using ScanAI you agree to them and to the <Link href="/privacy">Privacy Policy</Link>. You must be at least 18 years old. If you use ScanAI
            for an organisation, you confirm that you are allowed to accept these terms on its behalf.
          </p>
        </LegalSection>

        <LegalSection id="authorised-use" title="2. Authorised use only">
          <ul>
            <li>
              Before each website scan you confirm that you own the site or have the owner&rsquo;s written permission. That statement must be true. Keep proof
              of permission for any site you do not own.
            </li>
            <li>
              Checks that go beyond what a normal browser sees (exposed-file checks and active checks) run only after you prove ownership by publishing a
              verification token on the site or in its DNS. Do not publish a token on a site you are not authorised to control.
            </li>
            <li>
              You must follow every law that applies to you and to the site you scan. Examples include the US Computer Fraud and Abuse Act, the UK Computer
              Misuse Act 1990, EU Directive 2013/40/EU and the laws that implement it, and Nigeria&rsquo;s Cybercrimes (Prohibition, Prevention, etc.) Act 2015.
            </li>
            <li>
              Follow the rules of the site you test, including any bug bounty or disclosure policy, and the terms of its hosting provider.
            </li>
          </ul>
        </LegalSection>

        <LegalSection id="prohibited" title="3. What you must not do">
          <ul>
            <li>Scan any system you do not own or have permission to test.</li>
            <li>Use ScanAI, or its results, to attack, break into, overload or harm any system, or to steal or expose anyone&rsquo;s data.</li>
            <li>Get around rate limits, ownership checks or other safeguards, for example by using several accounts.</li>
            <li>Submit code or files you have no right to share, or that contain personal data you are not allowed to process.</li>
            <li>Attack, overload, reverse engineer or probe ScanAI itself, or try to reach other users&rsquo; data.</li>
            <li>Resell ScanAI or run it at scale for others without our written agreement.</li>
          </ul>
          <p>
            We may suspend or delete accounts that break these rules, without notice. Where the law requires it, we will cooperate with authorities who
            investigate misuse.
          </p>
        </LegalSection>

        <LegalSection id="your-content" title="4. Code and files you submit">
          <p>
            You keep all rights to what you submit. You give us only the permission needed to analyse it and show you the results. Pasted code is analysed in
            memory and not stored; see the <Link href="/privacy">Privacy Policy</Link> for what is kept and for how long.
          </p>
        </LegalSection>

        <LegalSection id="disclaimer" title="5. Disclaimer">
          <p>
            <strong>ScanAI is provided &ldquo;as is&rdquo; and &ldquo;as available&rdquo;, without warranties of any kind,</strong> whether express or implied,
            including warranties of accuracy, fitness for a particular purpose and non-infringement.
          </p>
          <ul>
            <li>
              <strong>Results can be wrong.</strong> Automated checks miss real problems (false negatives) and flag things that are not problems (false positives).
              A clean report does not mean a site or application is secure.
            </li>
            <li>
              <strong>It is not a penetration test, audit or certification,</strong> and it is not proof of compliance with any law or standard, including the OWASP
              Top 10, PCI DSS, ISO 27001, SOC 2 or data-protection laws.
            </li>
            <li>
              <strong>Suggested fixes and patches are examples.</strong> Review and test them before using them. You are responsible for changes you make to your
              systems.
            </li>
            <li>
              <strong>AI summaries</strong> are written by a language model from the findings and can contain mistakes. The findings themselves come from fixed
              rules, not from AI.
            </li>
            <li>
              <strong>Nothing on ScanAI is legal advice.</strong> If you are unsure whether you may test a system, ask its owner or a lawyer before you scan.
            </li>
            <li>We may change, pause or stop the service at any time, and we do not guarantee it will be available or free of errors.</li>
          </ul>
        </LegalSection>

        <LegalSection id="liability" title="6. Limitation of liability">
          <p>
            To the fullest extent the law allows, we are not liable for any indirect, incidental, special or consequential loss, or for loss of data, profits,
            revenue or business, arising from your use of ScanAI or from relying on its results. Because the service is free, our total liability for any claim
            is limited to the greater of the amount you paid us in the past 12 months or USD 50.
          </p>
          <p>
            Nothing in these terms limits liability that cannot be limited by law, such as liability for fraud, or for death or personal injury caused by
            negligence, and nothing affects rights you have as a consumer that cannot be waived.
          </p>
        </LegalSection>

        <LegalSection id="indemnity" title="7. Your responsibility to us">
          <p>
            If someone makes a claim against us because you scanned a system without permission or otherwise broke these terms or the law, you agree to cover
            the losses and reasonable costs this causes us, as far as the law allows.
          </p>
        </LegalSection>

        <LegalSection id="ending" title="8. Ending your use">
          <p>
            You can stop using ScanAI and delete your account at any time from the <Link href="/account">Account</Link> page. We may suspend or end your access
            if you break these terms, or if we need to in order to protect others or comply with the law.
          </p>
        </LegalSection>

        <LegalSection id="general" title="9. Changes and general terms">
          <ul>
            <li>We may update these terms. We will change the effective date above, and tell signed-in users before significant changes take effect.</li>
            <li>If any part of these terms cannot be enforced, the rest still applies.</li>
            {jurisdiction && (
              <li>
                These terms are governed by the laws of {jurisdiction}, without affecting mandatory consumer protections in the country where you live.
              </li>
            )}
            <li>Questions, abuse reports and legal notices: {contact}.</li>
          </ul>
        </LegalSection>
      </div>
    </div>
  );
}
