import Link from "next/link";

export default function ScanNotFound() {
  return (
    <div className="panel max-w-xl p-6">
      <h1 className="text-lg font-semibold">Scan not found</h1>
      <p className="mt-2 text-sm text-ink-2">It may have been deleted, or the link is wrong.</p>
      <Link href="/scan" className="btn-primary mt-4">
        Start a new scan
      </Link>
    </div>
  );
}
