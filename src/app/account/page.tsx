import type { Metadata } from "next";
import Link from "next/link";
import { deleteMyAccount, signOutOtherSessions } from "@/app/actions/account";
import { ChangePasswordForm } from "@/components/AccountForms";
import { ActionButton } from "@/components/ActionButton";
import { PageHero } from "@/components/PageHero";
import { requireUser } from "@/lib/auth/session";
import { scanRetentionDays } from "@/lib/scans/retention";

export const metadata: Metadata = { title: "Account" };

export default async function AccountPage() {
  const user = await requireUser("/account");
  return (
    <div className="space-y-8">
      <PageHero
        title="Account"
        lead={
          <p>
            Signed in as <span className="font-medium text-white">{user.email}</span>
            {user.role === "admin" && " (admin)"}.
          </p>
        }
      />
      <div className="max-w-2xl space-y-6">

      <section aria-labelledby="pw-h" className="panel space-y-4 p-6">
        <h2 id="pw-h" className="text-base font-semibold">
          Change password
        </h2>
        <ChangePasswordForm email={user.email} />
      </section>

      <section aria-labelledby="sess-h" className="panel space-y-3 p-6">
        <div>
          <h2 id="sess-h" className="text-base font-semibold">
            Other devices
          </h2>
          <p className="mt-1 text-sm text-ink-2">If you signed in on a shared or lost device, end those sessions. You stay signed in here.</p>
        </div>
        <ActionButton action={signOutOtherSessions} label="Sign out of other devices" pendingLabel="Signing out…" />
      </section>

      <section aria-labelledby="data-h" className="panel space-y-3 p-6">
        <div>
          <h2 id="data-h" className="text-base font-semibold">
            Your data
          </h2>
          <p className="mt-1 text-sm text-ink-2">
            Scan reports are deleted automatically after {scanRetentionDays()} days. You can delete a report sooner from its results page. Deleting your account
            removes your email, password hash, every scan report and every ownership verification straight away. See the{" "}
            <Link href="/privacy" className="font-medium text-accent underline underline-offset-2">
              Privacy Policy
            </Link>
            .
          </p>
        </div>
        {user.role === "admin" ? (
          <p className="text-sm text-muted">Admins cannot delete their own account. Ask another admin to remove your admin role first.</p>
        ) : (
          <ActionButton
            action={deleteMyAccount}
            label="Delete my account"
            pendingLabel="Deleting…"
            tone="danger"
            confirm={{ prompt: "This permanently deletes your account and all your scan reports. It cannot be undone.", confirmLabel: "Delete account permanently" }}
          />
        )}
      </section>
      </div>
    </div>
  );
}
