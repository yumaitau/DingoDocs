// Port of src/app/(app)/imports/organisation-import-form.tsx.
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useRef, useState, type FormEvent } from "react";
import { Button } from "@/components/ui/button";
import { action, ApiError } from "@/lib/api";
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
      if (error instanceof ApiError && error.status === 401) {
        window.location.assign(
          `/sign-in?next=${encodeURIComponent(window.location.pathname + window.location.search)}`,
        );
        return;
      }
      if (error instanceof ApiError && error.code === "mfa_required") {
        window.location.assign("/account/security");
        return;
      }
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
