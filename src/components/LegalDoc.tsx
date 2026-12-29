import type { ReactNode } from "react";

/** One numbered section of a legal page, with an anchor so other pages can link to it. */
export function LegalSection({ id, title, children }: { id: string; title: string; children: ReactNode }) {
  return (
    <section id={id} aria-labelledby={`${id}-h`} className="scroll-mt-20 space-y-3">
      <h2 id={`${id}-h`} className="text-[clamp(1.2rem,2vw,1.45rem)] leading-tight font-semibold tracking-[-0.015em]">
        {title}
      </h2>
      <div className="space-y-3 text-[15px] leading-relaxed text-ink-2 [&_a]:font-medium [&_a]:text-accent [&_a]:underline [&_a]:underline-offset-2 [&_li]:pl-1 [&_strong]:text-ink [&_ul]:list-disc [&_ul]:space-y-1.5 [&_ul]:pl-5">
        {children}
      </div>
    </section>
  );
}

/** A plain table for "what we keep and for how long". */
export function LegalTable({ head, rows }: { head: string[]; rows: ReactNode[][] }) {
  return (
    <div className="panel overflow-x-auto">
      <table className="w-full min-w-160 text-left text-sm">
        <thead>
          <tr className="border-b border-rule">
            {head.map((h) => (
              <th key={h} scope="col" className="label px-4 py-2.5 font-medium">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i} className="border-b border-rule align-top last:border-0">
              {r.map((c, j) => (
                <td key={j} className="px-4 py-3 text-ink-2">
                  {c}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function ContactLine({ email }: { email: string | null }) {
  return email ? (
    <a href={`mailto:${email}`}>{email}</a>
  ) : (
    // Deliberately visible: a public deployment must set LEGAL_CONTACT_EMAIL.
    <strong>[contact email not yet set: LEGAL_CONTACT_EMAIL]</strong>
  );
}
