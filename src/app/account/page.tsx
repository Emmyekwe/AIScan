import type { Metadata } from "next";
import { signOutOtherSessions } from "@/app/actions/account";
import { ChangePasswordForm } from "@/components/AccountForms";
import { ActionButton } from "@/components/ActionButton";
import { PageHero } from "@/components/PageHero";
import { requireUser } from "@/lib/auth/session";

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
      </div>
    </div>
  );
}
