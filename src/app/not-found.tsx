import Link from "next/link";

export default function NotFound() {
  return (
    <div className="panel max-w-xl p-6">
      <h1 className="text-lg font-semibold">Page not found</h1>
      <Link href="/" className="btn-primary mt-4">
        Go to the home page
      </Link>
    </div>
  );
}
