// OWNED BY reports. Port of src/components/reports/layout-editor.tsx.
// Visible text, labels, roles, test ids and Craft behaviour are unchanged;
// the server action becomes an `onSave` callback that posts to
// /api/app/reports/... and returns the redirect the action produced.
import { Editor, Element, Frame, useEditor, useNode } from "@craftjs/core";
import {
  createContext,
  memo,
  useContext,
  useRef,
  useState,
  useTransition,
  type ReactNode,
  type RefObject,
} from "react";
import {
  ArrowDown,
  ArrowUp,
  Copy,
  GripVertical,
  Plus,
  Redo2,
  Trash2,
  Undo2,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { ConfirmButton } from "@/components/ui/confirm-button";
import { SessionRecoveryAlert } from "@/components/ui/session-recovery-alert";
import { browserNavigation, formObject } from "@/lib/api";
import { safeInternalPath } from "@/lib/internal-path";
import {
  authRecoveryForError,
  useUnsavedChangesWarning,
  type AuthRecovery,
} from "@/lib/use-unsaved-changes";
import {
  MAX_IMAGE_LENGTH,
  newBlockId,
  osaiReadiness,
  safeReportImage,
  sectionTypes,
  type ReportSectionDefinition,
  type ReportTemplateDefinition,
} from "./lib";

const field =
  "mt-1 w-full rounded-md border bg-paper px-3 py-2 text-sm text-foreground";
const palette = [
  "prose",
  "code",
  "image",
  "page_break",
  "findings",
  "compliance",
  "cleanup",
  "detection",
  "scope",
  "evidence",
  "table_of_contents",
  "cover",
] as const;
export const label = (type: string) =>
  type === "prose"
    ? "Text"
    : type === "code"
      ? "Commands / code"
      : type === "image"
        ? "Screenshot"
        : type.replaceAll("_", " ");

export type SaveResult = { redirect?: string } | void;

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

export function ReportLayoutEditor({
  initialDefinition,
  onSave,
  submitLabel,
  children,
  starters,
  customCss = "",
  allowDefaultPageSize = true,
}: {
  initialDefinition: ReportTemplateDefinition;
  onSave: (data: Record<string, unknown>) => Promise<SaveResult>;
  submitLabel: string;
  children?: ReactNode;
  /** Starter catalogue; when present the "Start from" select is shown. */
  starters?: Record<string, ReportTemplateDefinition>;
  customCss?: string;
  /** When false (report drafts), hide the unset/default option and require explicit A4 or Letter. */
  allowDefaultPageSize?: boolean;
}) {
  const [definition, setDefinition] = useState(initialDefinition);
  const [generation, setGeneration] = useState(0);
  const [message, setMessage] = useState("");
  const [authRecovery, setAuthRecovery] = useState<AuthRecovery | null>(null);
  const [dirty, setDirty] = useState(false);
  const [pending, startTransition] = useTransition();
  const inFlight = useRef(false);
  const bypassUnload = useRef(false);
  const sectionsRef = useRef(initialDefinition.sections);
  const canvasMountedRef = useRef(false);
  useUnsavedChangesWarning(dirty, bypassUnload);
  const issues = definition.exam
    ? osaiReadiness(definition.sections, definition.exam.osid)
    : [];

  function markDirty() {
    bypassUnload.current = false;
    setDirty(true);
  }

  function updateDefinition(
    updater: (current: ReportTemplateDefinition) => ReportTemplateDefinition,
  ) {
    markDirty();
    setDefinition(updater);
  }

  function starter(kind: string) {
    const chosen = starters?.[kind] ?? starters?.pentest;
    if (!chosen) return;
    const next = clone(chosen);
    sectionsRef.current = next.sections;
    canvasMountedRef.current = false;
    markDirty();
    setAuthRecovery(null);
    setDefinition(next);
    setGeneration((value) => value + 1);
    setMessage("Starter loaded. Save to keep this layout.");
  }

  return (
    <form
      onInput={markDirty}
      onSubmit={(event) => {
        event.preventDefault();
        if (inFlight.current) return;
        inFlight.current = true;
        const data = formObject(event.currentTarget) as Record<string, unknown>;
        data.definition = JSON.stringify(definition);
        startTransition(async () => {
          setMessage("");
          setAuthRecovery(null);
          try {
            const result = await onSave(data);
            setDirty(false);
            setMessage("Saved successfully.");
            // A saved template version must mount a fresh editor.
            const redirect = safeInternalPath(result?.redirect, "");
            if (redirect) {
              bypassUnload.current = true;
              browserNavigation.assign(redirect);
            }
          } catch (error) {
            const recovery = authRecoveryForError(error);
            if (recovery) {
              setAuthRecovery(recovery);
              return;
            }
            const raw =
              error instanceof Error && error.message.trim()
                ? error.message.trim()
                : "";
            const looksLikeRawTrace =
              raw.startsWith("[") ||
              raw.startsWith("{") ||
              raw.startsWith("Failed query") ||
              raw === "Request validation failed" ||
              raw === "An unexpected error occurred";
            setMessage(
              raw && !looksLikeRawTrace
                ? raw
                : "Could not save. Check the highlighted settings and try again; your edits remain in the editor.",
            );
          } finally {
            inFlight.current = false;
          }
        });
      }}
      className="space-y-5"
      aria-label="Report layout editor"
    >
      {children}
      {starters && (
        <label className="block max-w-sm text-sm font-medium">
          Start from
          <select
            className={field}
            defaultValue=""
            onChange={(event) => {
              if (event.target.value) starter(event.target.value);
            }}
          >
            <option value="" disabled>
              Choose a starting layout
            </option>
            <option value="osai">OSAI exam report</option>
            <option value="pentest">Professional penetration test</option>
            <option value="red-team">Red team exercise</option>
            <option value="purple-team">Purple team exercise</option>
            <option value="essential-eight">
              Essential Eight and ISM assessment (draft layout)
            </option>
            <option value="cve-advisory">CVE security advisory</option>
            <option value="poc-exploit">PoC exploit write-up</option>
            <option value="blank">Blank report</option>
          </select>
          <span className="mt-1 block text-xs text-slate-600">
            Choosing a starter replaces unsaved layout edits.
          </span>
        </label>
      )}
      <details className="rounded-lg border p-4">
        <summary className="cursor-pointer font-medium">
          Branding and page text
        </summary>
        <div className="mt-3 grid gap-3 sm:grid-cols-3">
          <label className="text-sm">
            Organisation name
            <input
              className={field}
              value={definition.branding.organisationName ?? ""}
              onChange={(e) =>
                updateDefinition((d) => ({
                  ...d,
                  branding: { ...d.branding, organisationName: e.target.value },
                }))
              }
            />
          </label>
          <label className="text-sm">
            Primary colour
            <input
              className={`${field} h-10`}
              type="color"
              value={definition.branding.primaryColour}
              onChange={(e) =>
                updateDefinition((d) => ({
                  ...d,
                  branding: { ...d.branding, primaryColour: e.target.value },
                }))
              }
            />
          </label>
          <label className="text-sm">
            Accent colour
            <input
              className={`${field} h-10`}
              type="color"
              value={definition.branding.accentColour}
              onChange={(e) =>
                updateDefinition((d) => ({
                  ...d,
                  branding: { ...d.branding, accentColour: e.target.value },
                }))
              }
            />
          </label>
          <label className="text-sm">
            Classification
            <input
              className={field}
              value={definition.classification}
              onChange={(e) =>
                updateDefinition((d) => ({
                  ...d,
                  classification: e.target.value,
                  header:
                    d.header.right === d.classification
                      ? { ...d.header, right: e.target.value }
                      : d.header,
                }))
              }
            />
          </label>
          <label className="text-sm">
            Header
            <input
              className={field}
              value={definition.header.left ?? ""}
              onChange={(e) =>
                updateDefinition((d) => ({
                  ...d,
                  header: { ...d.header, left: e.target.value },
                }))
              }
            />
          </label>
          <label className="text-sm">
            Footer
            <input
              className={field}
              value={definition.footer.left ?? ""}
              onChange={(e) =>
                updateDefinition((d) => ({
                  ...d,
                  footer: { ...d.footer, left: e.target.value },
                }))
              }
            />
          </label>
          <label className="text-sm">
            Page size
            <select
              className={field}
              value={
                allowDefaultPageSize
                  ? (definition.typography.pageSize ?? "")
                  : definition.typography.pageSize === "LETTER"
                    ? "LETTER"
                    : "A4"
              }
              onChange={(e) => {
                const value = e.target.value;
                updateDefinition((d) => ({
                  ...d,
                  typography: {
                    ...d.typography,
                    pageSize:
                      value === "A4" || value === "LETTER"
                        ? value
                        : allowDefaultPageSize
                          ? undefined
                          : "A4",
                  },
                }));
              }}
            >
              {allowDefaultPageSize ? (
                <option value="">Default (A4, or client preference)</option>
              ) : null}
              <option value="A4">A4</option>
              <option value="LETTER">Letter</option>
            </select>
          </label>
        </div>
      </details>
      {definition.exam && (
        <fieldset className="rounded-lg border border-sky-200 bg-sky-50 p-4 text-slate-900">
          <legend className="px-2 font-semibold">OSAI candidate details</legend>
          <div className="grid gap-3 sm:grid-cols-3">
            {(
              [
                ["osid", "OSID", "OS-12345"],
                ["candidateName", "Candidate name", ""],
                ["candidateEmail", "Candidate email", ""],
              ] as const
            ).map(([key, title, placeholder]) => (
              <label key={key} className="text-sm">
                {title}
                <input
                  className={field}
                  placeholder={placeholder}
                  type={key === "candidateEmail" ? "email" : "text"}
                  value={definition.exam![key]}
                  onChange={(event) =>
                    updateDefinition((d) => ({
                      ...d,
                      exam: { ...d.exam!, [key]: event.target.value },
                    }))
                  }
                />
              </label>
            ))}
          </div>
          <p className="mt-3 text-sm">
            Review every target, screenshot, command, source and AI interaction
            before submission. This checklist cannot verify completeness or
            guarantee a score.
          </p>
          {issues.length > 0 && (
            <ul className="mt-2 list-disc space-y-1 pl-5 text-sm">
              {issues.map((issue) => (
                <li key={issue}>{issue}</li>
              ))}
            </ul>
          )}
        </fieldset>
      )}
      <ReportCanvasEditor
        key={generation}
        sections={definition.sections}
        onSectionsChange={(sections) => {
          if (!canvasMountedRef.current) {
            canvasMountedRef.current = true;
            sectionsRef.current = sections;
            setDefinition((d) => ({ ...d, sections }));
            return;
          }
          if (
            JSON.stringify(sectionsRef.current) === JSON.stringify(sections)
          ) {
            return;
          }
          sectionsRef.current = sections;
          markDirty();
          setDefinition((d) => ({ ...d, sections }));
        }}
      />
      <details className="rounded-lg border p-4">
        <summary className="cursor-pointer text-sm font-medium">
          Advanced print CSS
        </summary>
        <p className="mt-2 text-xs text-slate-600">
          Applies to HTML only. PDF and Word use the report blocks and branding
          settings.
        </p>
        <textarea
          className={`${field} min-h-24 font-mono`}
          aria-label="Advanced print CSS"
          name="customCss"
          defaultValue={customCss}
        />
      </details>
      <SessionRecoveryAlert recovery={authRecovery} />
      <div className="flex flex-wrap items-center gap-4">
        <Button type="submit" disabled={pending}>
          {pending ? "Saving…" : submitLabel}
        </Button>
        <p role="status" aria-live="polite" className="text-sm">
          {message || (dirty && !pending ? "Unsaved changes" : "")}
        </p>
      </div>
    </form>
  );
}

const resolver = { ReportCanvas, ReportBlock };

const InspectorFocusContext = createContext<() => void>(() => {});

// Craft reads <Editor> and <Frame> props only on mount, and re-rendering
// <Editor> mid-drag breaks drops (see the original component's note), so
// render the editor once per layout. The parent's `key` remounts it when a
// starter is chosen.
const ReportCanvasEditor = memo(
  function ReportCanvasEditor({
    sections,
    onSectionsChange,
  }: {
    sections: ReportSectionDefinition[];
    onSectionsChange: (sections: ReportSectionDefinition[]) => void;
  }) {
    const inspectorRef = useRef<HTMLElement | null>(null);
    const focusInspector = () => {
      window.setTimeout(() => {
        inspectorRef.current?.focus();
      }, 0);
    };
    return (
      <InspectorFocusContext.Provider value={focusInspector}>
        <Editor
          resolver={resolver}
          onNodesChange={(query) => {
            const nodes = query.getSerializedNodes();
            if (!nodes.ROOT) return;
            const seen = new Set<string>();
            const next = nodes.ROOT.nodes.map((id) => {
              const section = nodes[id]!.props
                .section as ReportSectionDefinition;
              const stableId =
                section.id && !seen.has(section.id) ? section.id : id;
              seen.add(stableId);
              return { ...section, id: stableId };
            });
            if (next.length) onSectionsChange(next);
          }}
        >
          <div className="rounded-xl border bg-muted/40">
            <EditorToolbar />
            <div className="grid min-w-0 gap-4 p-3 xl:grid-cols-[150px_minmax(0,1fr)_240px]">
              <BlockPalette />
              <div
                className="min-w-0 overflow-auto rounded-lg bg-slate-200 p-3"
                style={{ maxHeight: "75vh" }}
                data-testid="report-canvas-scroll"
              >
                <Frame>
                  <Element is={ReportCanvas} canvas id="ROOT">
                    {sections.map((section) => (
                      <ReportBlock key={section.id} section={section} />
                    ))}
                  </Element>
                </Frame>
              </div>
              <BlockInspector inspectorRef={inspectorRef} />
            </div>
          </div>
        </Editor>
      </InspectorFocusContext.Provider>
    );
  },
  () => true,
);

function ReportCanvas({ children }: { children?: ReactNode }) {
  const {
    connectors: { connect },
  } = useNode();
  return (
    <div
      ref={(element) => {
        if (element) connect(element);
      }}
      className="mx-auto min-h-[700px] max-w-[820px] space-y-4 bg-white p-6 text-slate-900 shadow-sm"
      data-testid="report-canvas"
    >
      {children}
    </div>
  );
}
ReportCanvas.craft = {
  rules: {
    canMoveIn: (nodes: Array<{ data: { type: unknown } }>) =>
      nodes.every((node) => node.data.type === ReportBlock),
  },
};

function ReportBlock({ section }: { section: ReportSectionDefinition }) {
  const {
    id,
    connectors: { connect, drag },
    selected,
    actions: { setProp },
  } = useNode((node) => ({ selected: node.events.selected }));
  const { actions } = useEditor();
  const focusInspector = useContext(InspectorFocusContext);
  const image = safeReportImage(section.options?.imageDataUri);
  return (
    <section
      ref={(element) => {
        if (element) connect(element);
      }}
      onClick={() => actions.selectNode(id)}
      className={`group relative rounded border p-4 ${selected ? "border-sky-700 ring-2 ring-sky-100" : "border-transparent hover:border-slate-300"}`}
      data-testid="report-block"
      data-block-title={section.title}
    >
      <button
        ref={(element) => {
          if (element) drag(element);
        }}
        type="button"
        aria-label={`Drag ${section.title || label(section.type)}`}
        onClick={(event) => {
          event.stopPropagation();
          actions.selectNode(id);
        }}
        className="absolute right-1 top-1 cursor-grab rounded bg-slate-100 p-1 text-slate-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-600"
      >
        <GripVertical className="size-4" />
      </button>
      <div className="mb-2 flex items-center gap-2 pr-8">
        <button
          type="button"
          aria-pressed={selected}
          aria-label={`Select ${section.title || label(section.type)} block`}
          onClick={(event) => {
            event.stopPropagation();
            actions.selectNode(id);
            focusInspector();
          }}
          className="rounded text-left text-[10px] font-semibold uppercase tracking-wide text-slate-600 hover:text-sky-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-600"
        >
          {label(section.type)}
          {selected ? " · Selected" : ""}
        </button>
      </div>
      {section.type === "page_break" ? (
        <div className="border-t border-dashed py-3 text-center text-sm text-slate-500">
          Page break
        </div>
      ) : (
        <>
          <h3
            className={`${section.type === "cover" ? "py-8 text-3xl" : "text-lg"} mb-2 pr-5 font-semibold`}
          >
            {section.title || label(section.type)}
          </h3>
          {section.type === "image" ? (
            image ? (
              <img
                src={image}
                alt={section.content || "Report screenshot"}
                className="h-auto max-w-full"
              />
            ) : (
              <div className="rounded border border-dashed p-8 text-center text-sm text-slate-600">
                Select this block to upload a screenshot
              </div>
            )
          ) : section.type === "code" ? (
            <pre className="overflow-x-auto whitespace-pre-wrap break-words rounded bg-slate-100 p-3 font-mono text-xs">
              {section.content || "Add commands or code in the block settings"}
            </pre>
          ) : (
            <div
              contentEditable
              suppressContentEditableWarning
              tabIndex={0}
              role="textbox"
              aria-multiline="true"
              aria-label={`Content for ${section.title || label(section.type)}`}
              className="min-h-6 whitespace-pre-wrap text-sm leading-6 outline-none focus:ring-2 focus:ring-sky-200"
              onFocus={() => {
                if (!selected) actions.selectNode(id);
              }}
              onBlur={(event) => {
                const content = event.currentTarget.innerText;
                if (content !== section.content)
                  setProp((props: { section: ReportSectionDefinition }) => {
                    props.section.content = content;
                  });
              }}
            >
              {section.content}
            </div>
          )}
          {!section.content &&
            !["image", "code", "cover"].includes(section.type) && (
              <p className="text-xs text-slate-500">
                {["prose", "appendix", "executive_summary"].includes(
                  section.type,
                )
                  ? "Click to write, or use block settings."
                  : "Populated from engagement data when the report is created."}
              </p>
            )}
        </>
      )}
    </section>
  );
}

function EditorToolbar() {
  const { actions, undo, redo } = useEditor((_, query) => ({
    undo: query.history.canUndo(),
    redo: query.history.canRedo(),
  }));
  return (
    <div className="flex items-center justify-between gap-3 border-b p-3">
      <h2 className="text-sm font-medium">
        Drag blocks to arrange your report
      </h2>
      <div className="flex gap-2">
        <Button
          type="button"
          size="sm"
          variant="secondary"
          disabled={!undo}
          onClick={() => actions.history.undo()}
        >
          <Undo2 className="size-4" />
          Undo
        </Button>
        <Button
          type="button"
          size="sm"
          variant="secondary"
          disabled={!redo}
          onClick={() => actions.history.redo()}
        >
          <Redo2 className="size-4" />
          Redo
        </Button>
      </div>
    </div>
  );
}

function BlockPalette() {
  const { connectors, actions, query } = useEditor();
  function element(type: string) {
    return (
      <ReportBlock
        section={{
          id: newBlockId(),
          type,
          title: label(type),
          content: "",
        }}
      />
    );
  }
  return (
    <aside aria-label="Report blocks" className="space-y-2">
      <h3 className="mb-3 text-xs font-semibold uppercase text-slate-600">
        Add a block
      </h3>
      {palette.map((type) => (
        <button
          key={type}
          type="button"
          ref={(node) => {
            if (node) connectors.create(node, element(type));
          }}
          onClick={() =>
            actions.addNodeTree(
              query.parseReactElement(element(type)).toNodeTree(),
              "ROOT",
            )
          }
          className="flex w-full cursor-grab items-center gap-2 rounded-md border bg-paper px-3 py-2 text-left text-sm capitalize hover:border-sky-600"
        >
          <Plus className="size-3" />
          {label(type)}
        </button>
      ))}
      <p className="pt-2 text-xs leading-5 text-slate-600">
        Drag onto the page or click to append. Select a block to edit,
        duplicate, or move with buttons.
      </p>
    </aside>
  );
}

function BlockInspector({
  inspectorRef,
}: {
  inspectorRef?: RefObject<HTMLElement | null>;
}) {
  const { actions, query, selectedId, section, order } = useEditor((state) => {
    const selectedId = [...state.events.selected][0];
    return {
      selectedId,
      section: selectedId
        ? (state.nodes[selectedId]?.data.props.section as
            ReportSectionDefinition | undefined)
        : undefined,
      order: state.nodes.ROOT?.data.nodes ?? [],
    };
  });
  const [uploadError, setUploadError] = useState<{
    id: string;
    message: string;
  } | null>(null);
  if (!section || !selectedId)
    return (
      <aside className="p-2 text-sm text-slate-600">
        Select a report block to edit its content and settings.
      </aside>
    );
  const error = uploadError?.id === selectedId ? uploadError.message : "";
  const index = order.indexOf(selectedId);
  function update(change: Partial<ReportSectionDefinition>) {
    actions.setProp(
      selectedId!,
      (props: { section: ReportSectionDefinition }) => {
        props.section = { ...props.section, ...change };
      },
    );
  }
  async function upload(file?: File) {
    if (!file) return;
    const targetId = selectedId;
    if (!targetId) return;
    setUploadError(null);
    if (
      !["image/png", "image/jpeg"].includes(file.type) ||
      file.size > 2_000_000
    ) {
      setUploadError({
        id: targetId,
        message: "Choose a PNG or JPEG screenshot under 2 MB.",
      });
      return;
    }
    const reader = new FileReader();
    reader.onerror = () =>
      setUploadError({ id: targetId, message: "Could not read this image." });
    reader.onload = () => {
      if (!query.getNodes()[targetId]) return;
      const imageDataUri = String(reader.result);
      if (
        imageDataUri.length > MAX_IMAGE_LENGTH ||
        !safeReportImage(imageDataUri)
      )
        setUploadError({
          id: targetId,
          message: "Invalid PNG or JPEG image.",
        });
      else
        actions.setProp(
          targetId,
          (props: { section: ReportSectionDefinition }) => {
            props.section = {
              ...props.section,
              options: { ...props.section.options, imageDataUri },
            };
          },
        );
    };
    reader.readAsDataURL(file);
  }
  return (
    <aside
      ref={inspectorRef}
      tabIndex={-1}
      className="space-y-3 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-600"
      aria-label="Block settings"
    >
      <h3 className="text-xs font-semibold uppercase text-slate-600">
        Block settings
      </h3>
      <label className="block text-sm">
        Block title
        <input
          className={field}
          value={section.title ?? ""}
          onChange={(e) => update({ title: e.target.value })}
        />
      </label>
      <label className="block text-sm">
        Block type
        <select
          className={field}
          value={section.type}
          onChange={(e) => update({ type: e.target.value })}
        >
          {sectionTypes.map((type) => (
            <option key={type} value={type}>
              {label(type)}
            </option>
          ))}
        </select>
      </label>
      {section.type !== "page_break" && (
        <label className="block text-sm">
          {section.type === "image" ? "Screenshot caption" : "Block content"}
          <textarea
            aria-label={
              section.type === "image" ? "Screenshot caption" : "Block content"
            }
            className={`${field} min-h-48 ${section.type === "code" ? "font-mono text-xs" : ""}`}
            value={section.content ?? ""}
            onChange={(e) => update({ content: e.target.value })}
          />
        </label>
      )}
      {section.type === "reusable_content" && (
        <label className="block text-sm">
          Reusable content key
          <input
            className={field}
            value={section.reusableKey ?? ""}
            onChange={(e) => update({ reusableKey: e.target.value })}
          />
        </label>
      )}
      {section.type === "image" && (
        <>
          <label className="block text-sm">
            Upload screenshot
            <input
              className={`${field} text-xs`}
              type="file"
              accept="image/png,image/jpeg"
              onChange={(e) => {
                const file = e.target.files?.[0];
                e.currentTarget.value = "";
                void upload(file);
              }}
            />
          </label>
          <p className="text-xs text-slate-600">
            PNG or JPEG, under 2 MB. Use readable crops; add more blocks for
            each attack stage.
          </p>
          {section.options?.imageDataUri && (
            <Button
              type="button"
              size="sm"
              variant="secondary"
              onClick={() =>
                update({ options: { ...section.options, imageDataUri: "" } })
              }
            >
              Remove image
            </Button>
          )}
        </>
      )}
      <label className="flex items-center gap-2 text-sm">
        <input
          type="checkbox"
          checked={section.options?.pageBreakBefore === true}
          onChange={(e) =>
            update({
              options: {
                ...section.options,
                pageBreakBefore: e.target.checked,
              },
            })
          }
        />
        Start on new page
      </label>
      {error && (
        <p role="alert" className="text-sm text-red-700">
          {error}
        </p>
      )}
      <div className="flex flex-wrap gap-2">
        <Button
          type="button"
          size="sm"
          variant="secondary"
          aria-label="Move block up"
          disabled={index <= 0}
          onClick={() => actions.move(selectedId, "ROOT", index - 1)}
        >
          <ArrowUp className="size-4" />
        </Button>
        <Button
          type="button"
          size="sm"
          variant="secondary"
          aria-label="Move block down"
          disabled={index < 0 || index >= order.length - 1}
          onClick={() => actions.move(selectedId, "ROOT", index + 2)}
        >
          <ArrowDown className="size-4" />
        </Button>
        <Button
          type="button"
          size="sm"
          variant="secondary"
          aria-label="Duplicate block"
          onClick={() =>
            actions.addNodeTree(
              query
                .parseReactElement(
                  <ReportBlock
                    section={{ ...clone(section), id: newBlockId() }}
                  />,
                )
                .toNodeTree(),
              "ROOT",
            )
          }
        >
          <Copy className="size-4" />
        </Button>
        <ConfirmButton
          aria-label="Delete block"
          disabled={order.length <= 1}
          title="Delete this block?"
          description="The block and its content are removed from the layout."
          confirmLabel="Delete block"
          onConfirm={() => actions.delete(selectedId)}
        >
          <Trash2 className="size-4" />
        </ConfirmButton>
      </div>
    </aside>
  );
}
