import Link from "next/link";

export const KIND_LABEL: Record<string, string> = { url: "Website", code: "Code", manifest: "Manifest" };

export function PageIntro({ title, children }: { title: string; children?: React.ReactNode }) {
  return (
    <div className="space-y-1">
      <h2 className="text-xl font-semibold tracking-tight">{title}</h2>
      {children && <p className="max-w-2xl text-sm text-ink-2">{children}</p>}
    </div>
  );
}

export function RoleText({ role }: { role: string }) {
  return role === "admin" ? <span className="font-medium text-accent">Admin</span> : <span className="text-ink-2">User</span>;
}

export function AccountStatus({ disabled }: { disabled: boolean }) {
  return disabled ? <span className="font-medium text-sev-critical">Suspended</span> : <span className="text-ok">Active</span>;
}

/** Previous / next pagination that keeps the current filters. */
export function Pager({
  page,
  pageCount,
  total,
  href,
  noun,
}: {
  page: number;
  pageCount: number;
  total: number;
  href: (page: number) => string;
  /** [singular, plural] */
  noun: [string, string];
}) {
  return (
    <nav aria-label="Pagination" className="flex flex-wrap items-center justify-between gap-3 text-sm">
      <p className="text-muted">
        {total === 0 ? `No ${noun[1]}` : `${total} ${total === 1 ? noun[0] : noun[1]}`}
        {pageCount > 1 && ` · page ${page} of ${pageCount}`}
      </p>
      {pageCount > 1 && (
        <div className="flex gap-2">
          {page > 1 ? (
            <Link className="btn-secondary" href={href(page - 1)} rel="prev">
              Previous
            </Link>
          ) : (
            <span aria-disabled="true" className="btn-secondary pointer-events-none opacity-50">
              Previous
            </span>
          )}
          {page < pageCount ? (
            <Link className="btn-secondary" href={href(page + 1)} rel="next">
              Next
            </Link>
          ) : (
            <span aria-disabled="true" className="btn-secondary pointer-events-none opacity-50">
              Next
            </span>
          )}
        </div>
      )}
    </nav>
  );
}

/** Confirmation shown after a redirect, e.g. ?deleted=1. */
export function Notice({ children }: { children: React.ReactNode }) {
  return (
    <p role="status" className="border-l-2 border-ok bg-panel px-3 py-2 text-sm">
      {children}
    </p>
  );
}

const ACTION_LABEL: Record<string, string> = {
  "user.create": "Created account",
  "user.role": "Changed role",
  "user.suspend": "Suspended account",
  "user.reactivate": "Reactivated account",
  "user.sessions.revoke": "Signed user out",
  "user.password.reset": "Set new password",
  "user.delete": "Deleted account",
  "scan.delete": "Deleted scan",
};
export const actionLabel = (a: string) => ACTION_LABEL[a] ?? a;

export function TableSkeleton({ label }: { label: string }) {
  return (
    <div role="status" className="panel h-64 animate-pulse bg-sunken/50">
      <span className="sr-only">{label}</span>
    </div>
  );
}
