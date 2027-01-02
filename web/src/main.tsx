import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { RouterProvider } from "react-router";
import { createAppRouter } from "@/app/router";
import { ApiError } from "@/lib/api";
import { startLoadHold } from "@/lib/load-hold";
import { hasUnsavedInput } from "@/lib/session-activity";
import "@/styles/globals.css";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      // 4xx responses are answers, not transient failures.
      retry: (count, error) =>
        !(error instanceof ApiError && error.status < 500) && count < 2,
      refetchOnWindowFocus: false,
      // The session may have ended while offline. A failed refetch would
      // replace the page, and the text typed into it, with the sign-in page.
      refetchOnReconnect: () => !hasUnsavedInput(),
    },
  },
});

const router = createAppRouter();
// Keep the document `load` event pending until the first page has its data,
// like the server-rendered Next pages (see load-hold.ts).
startLoadHold(queryClient, router);

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>
  </StrictMode>,
);
