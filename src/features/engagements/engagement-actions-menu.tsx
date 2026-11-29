"use client";

import * as DropdownMenu from "@radix-ui/react-dropdown-menu";
import {
  ArrowLeftRight,
  ChevronDown,
  FileText,
  History,
  ShieldCheck,
  Target,
} from "lucide-react";
import Link from "next/link";
import { Button } from "@/components/ui/button";

export function EngagementActionsMenu({
  engagementId,
}: {
  engagementId: string;
}) {
  const itemClass =
    "flex cursor-default items-center gap-2 rounded-md px-2.5 py-2 text-sm text-slate-700 outline-none focus:bg-[var(--harbour-50)] focus:text-[var(--harbour-700)]";
  return (
    <DropdownMenu.Root>
      <DropdownMenu.Trigger asChild>
        <Button type="button" variant="secondary">
          More actions
          <ChevronDown className="size-4" aria-hidden="true" />
        </Button>
      </DropdownMenu.Trigger>
      <DropdownMenu.Portal>
        <DropdownMenu.Content
          align="end"
          sideOffset={6}
          className="z-50 min-w-52 rounded-lg border bg-paper p-1.5 shadow-[0_16px_40px_rgba(28,45,65,0.16)]"
        >
          <DropdownMenu.Item asChild className={itemClass}>
            <Link href={`/engagements/${engagementId}?view=scope`}>
              <Target className="size-4 text-slate-500" aria-hidden="true" />
              Manage scope
            </Link>
          </DropdownMenu.Item>
          <DropdownMenu.Item asChild className={itemClass}>
            <Link href={`/engagements/${engagementId}?view=findings`}>
              <ShieldCheck
                className="size-4 text-slate-500"
                aria-hidden="true"
              />
              Draft finding
            </Link>
          </DropdownMenu.Item>
          <DropdownMenu.Item asChild className={itemClass}>
            <Link href={`/engagements/${engagementId}?view=reports`}>
              <FileText className="size-4 text-slate-500" aria-hidden="true" />
              Manage reports
            </Link>
          </DropdownMenu.Item>
          <DropdownMenu.Separator className="my-1 border-t" />
          <DropdownMenu.Item asChild className={itemClass}>
            <Link href="/imports">
              <ArrowLeftRight
                className="size-4 text-slate-500"
                aria-hidden="true"
              />
              Import scanner output
            </Link>
          </DropdownMenu.Item>
          <DropdownMenu.Item asChild className={itemClass}>
            <Link href={`/audit?q=${encodeURIComponent(engagementId)}`}>
              <History className="size-4 text-slate-500" aria-hidden="true" />
              View audit trail
            </Link>
          </DropdownMenu.Item>
        </DropdownMenu.Content>
      </DropdownMenu.Portal>
    </DropdownMenu.Root>
  );
}
