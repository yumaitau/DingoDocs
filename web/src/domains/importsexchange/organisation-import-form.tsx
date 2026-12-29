// Port of src/app/(app)/imports/organisation-import-form.tsx.
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useRef, useState, type FormEvent } from "react";
import { Button } from "@/components/ui/button";
import { action, ApiError, redirectOnAuthError } from "@/lib/api";
import { endpoints, importsKey, type OrganisationImportState } from "./api";

export function OrganisationImportForm() {
  const queryClient = useQueryClient();
  const [state, setState] = useState<OrganisationImportState>({});
  const inFlight = useRef(false);
  const mutation = useMutation({
    mutationFn: (data: FormData) =>
      action<OrganisationImportState>(endpoints.importOrganisationBundle, data),
    onSuccess: (result) => {
      setState(result.data ?? {});
      void queryClient.invalidateQueries({ queryKey: importsKey });
    },
    onError: (error) => {
      if (redirectOnAuthError(error)) return;
      setState({
        error:
          error instanceof ApiError
            ? error.message
            : "Organisation import failed",
      });
    },
    onSettled: () => {
      inFlight.current = false;
    },
  });
  const onSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (inFlight.current || mutation.isPending) return;
    inFlight.current = true;
    mutation.mutate(new FormData(event.currentTarget));
  };
  return (
    <form onSubmit={onSubmit} className="space-y-4">
      <label className="block text-sm font-medium">
        Organisation export JSON
        <input
          type="file"
          name="file"
          required
          accept=".json,application/json"
          className="mt-1 block w-full text-sm"
        />
      </label>
      <label className="flex items-start gap-2.5 text-sm text-slate-700">
        <input
          type="checkbox"
          name="allowDifferentOrganisation"
          value="true"
          className="mt-0.5 h-4 w-4 rounded border-slate-300"
        />
        <span>
          Import a bundle from another organisation (handover or fresh
          installation). Imported records receive new IDs in this organisation;
          findings and scope versions always start as drafts.
        </span>
      </label>
      <Button type="submit" disabled={mutation.isPending}>
        {mutation.isPending ? "Importing…" : "Import organisation bundle"}
      </Button>
      {state.error || state.message ? (
        <p
          role={state.error ? "alert" : "status"}
          className={`rounded-md border p-3 text-sm ${state.error ? "border-red-200 bg-red-50 text-red-800" : "border-emerald-200 bg-emerald-50 text-slate-800"}`}
        >
          {state.error ?? state.message}
        </p>
      ) : null}
    </form>
  );
}
