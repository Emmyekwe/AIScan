import { redirect } from "next/navigation";

/** Settings moved into the admin area. Non-admins who follow an old link get a 404 there. */
export default function SettingsRedirect() {
  redirect("/admin/settings");
}
