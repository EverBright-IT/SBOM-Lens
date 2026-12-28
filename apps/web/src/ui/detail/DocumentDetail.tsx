import { useMemo } from 'react';
import type {
  CompositionStatement,
  DocumentId,
  LoadedDocument,
  ProfileCheckResult,
  SbomDocument,
  WorkspaceState,
} from '@sbomlens/core';
import {
  coverageShare,
  documentIssues,
  evaluateProfile,
  isSpecFinding,
  profileReportToMarkdown,
  reachableDocs,
  refKey,
} from '@sbomlens/core';
import {
  builtinProfileName,
  extraBuiltinProfiles,
  originNote,
  qualityProfiles,
  removeProfile,
  setActiveProfile,
  useActiveProfile,
} from '../../app/profiles';
import { useAppStore } from '../../app/store';
import { host } from '../../host/adapter';
import { CheckIcon, CloseIcon } from '../icons';
import { DETAIL_LIST_CAP, moreThan } from '../clip';
import { revealElement, selectTarget } from '../navigate';
import { formatBytes, formatCount } from '../nodeInfo';
import { Chip, FieldRow, Section } from './FieldRow';
import { PropertiesSection } from './PropertiesSection';
import { VexDocumentsSection } from './VexSection';
import { AcceptanceReportSection } from './AcceptanceSection';
import { docsFor } from './specDocs';

export function DocumentDetail({ ws, loaded }: { ws: WorkspaceState; loaded: LoadedDocument }) {
  const actions = useAppStore((s) => s.actions);
  const doc = loaded.document;
  const D = docsFor(doc).document;
  // Two different questions, two different rows: spec findings say the
  // document violates its own specification, parser notes say we had trouble
  // reading it. Lumping them together left the reader guessing which it was.
  const specFindings = doc.diagnostics.filter((d) => isSpecFinding(d.code)).length;
  const parserNotes = doc.diagnostics.length - specFindings;

  return (
    <div className="space-y-3">
      <Section title="Document">
        <FieldRow
          label="Namespace"
          value={doc.namespace ?? undefined}
          mono
          copyable
          info={D.documentNamespace}
        />
        <FieldRow
          label="Spec"
          value={`${doc.spec.version} (${doc.spec.serialization})`}
          info={D.spdxVersion}
        />
        <FieldRow label="Created" value={doc.created} info={D.created} />
        <FieldRow
          label="Creators"
          value={doc.creators.join(' · ') || undefined}
          info={D.creators}
        />
        <FieldRow label="Supplier" value={doc.describedSupplier?.name} info={D.supplier} />
        <FieldRow
          label="Supplier country"
          value={doc.describedSupplier?.country}
          info={D.supplierCountry}
        />
        <FieldRow label="Data license" value={doc.dataLicense} info={D.dataLicense} />
        <FieldRow label="Comment" value={doc.comment} info={D.comment} />
        <FieldRow
          label="Contents"
          value={`${formatCount(loaded.indexes.packageCount)} package${loaded.indexes.packageCount === 1 ? '' : 's'} · ${formatCount(loaded.indexes.fileCount)} file${loaded.indexes.fileCount === 1 ? '' : 's'} · ${formatCount(doc.relationships.length)} relationship${doc.relationships.length === 1 ? '' : 's'}`}
        />
        <FieldRow label="Vulnerability data" value={vulnerabilityDataLabel(doc)} />
        <FieldRow
          label="Source file"
          value={`${loaded.source.fileName} (${formatBytes(loaded.source.byteSize)})`}
        />
        <FieldRow label="SHA-1" value={loaded.source.sha1} mono copyable />
        {specFindings > 0 && (
          <div className="grid grid-cols-[9rem_1fr] items-baseline gap-x-3 py-1">
            <div className="text-xs text-slate-400 dark:text-slate-500">Spec findings</div>
            <button
              type="button"
              className="w-fit text-[13px] text-amber-700 hover:underline dark:text-amber-400"
              onClick={() => actions.openDiagnostics({ specOnly: true })}
            >
              {specFindings} spec finding{specFindings === 1 ? '' : 's'}
            </button>
          </div>
        )}
        {parserNotes > 0 && (
          <div className="grid grid-cols-[9rem_1fr] items-baseline gap-x-3 py-1">
            <div className="text-xs text-slate-400 dark:text-slate-500">Diagnostics</div>
            <button
              type="button"
              className="w-fit text-[13px] text-amber-700 hover:underline dark:text-amber-400"
              onClick={() => actions.openDiagnostics({ specOnly: false })}
            >
              {parserNotes} parser note{parserNotes === 1 ? '' : 's'}
            </button>
          </div>
        )}
      </Section>


      {doc.externalDocumentRefs.length > 0 && (
        <Section
          title={`External documents (${doc.externalDocumentRefs.length})`}
          info={D.externalDocumentRefs}
        >
          <div className="space-y-1.5">
            {doc.externalDocumentRefs.slice(0, DETAIL_LIST_CAP).map((ref) => (
              <ExternalRefRow
                key={ref.docRef}
                ws={ws}
                docId={doc.id}
                docRef={ref.docRef}
                uri={ref.uri}
              />
            ))}
            {doc.externalDocumentRefs.length > DETAIL_LIST_CAP && (
              <p className="text-xs text-slate-400">{moreThan(DETAIL_LIST_CAP, doc.externalDocumentRefs.length)}</p>
            )}
          </div>
        </Section>
      )}

      {((doc.compositions?.length ?? 0) > 0 || doc.compositionsUnread) && (
        <CompositionsSection loaded={loaded} />
      )}

      {doc.documentProperties?.metadata && (
        <PropertiesSection
          title="Metadata properties"
          properties={doc.documentProperties.metadata.entries}
          stated={doc.documentProperties.metadata.stated}
        />
      )}
      {doc.documentProperties?.bom && (
        <PropertiesSection
          title="Top-level properties"
          properties={doc.documentProperties.bom.entries}
          stated={doc.documentProperties.bom.stated}
        />
      )}

      <QualitySection ws={ws} loaded={loaded} />

      <VexDocumentsSection />
      <AcceptanceReportSection />

      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          title="Show every package of this document and all documents reachable through its resolved references"
          onClick={() => {
            const cascade = reachableDocs(ws, doc.id);
            actions.setFacetDocs(cascade);
            actions.setView('inventory');
            actions.toast(
              `Inventory filtered to ${cascade.length} document${cascade.length === 1 ? '' : 's'} of this cascade`,
              'info',
            );
          }}
          className="rounded border border-slate-200 px-2 py-1 text-xs text-slate-600 hover:border-accent-300 hover:text-accent-700 dark:border-slate-700 dark:text-slate-300 dark:hover:border-accent-700 dark:hover:text-accent-400"
        >
          Show cascade in Inventory
        </button>
        <button
          type="button"
          onClick={() => actions.requestRemoval([doc.id])}
          className="rounded border border-slate-200 px-2 py-1 text-xs text-slate-500 hover:border-red-300 hover:text-red-700 dark:border-slate-700 dark:text-slate-400 dark:hover:border-red-800 dark:hover:text-red-400"
        >
          Remove from workspace...
        </button>
      </div>
    </div>
  );
}

/** Factual coverage against the active compliance profile — no invented score. */
function QualitySection({ ws, loaded }: { ws: WorkspaceState; loaded: LoadedDocument }) {
  const actions = useAppStore((s) => s.actions);
  // A profile that carries a licence policy only belongs to the Licenses view.
  const allProfiles = useAppStore((s) => s.profiles);
  const profiles = useMemo(() => qualityProfiles(allProfiles), [allProfiles]);
  const activeProfileId = useAppStore((s) => s.activeProfileId);
  const profile = useActiveProfile();
  const report = useMemo(() => evaluateProfile(ws, loaded, profile), [ws, loaded, profile]);
  const issues = useMemo(() => documentIssues(ws, loaded), [ws, loaded]);
  if (report.packagesTotal === 0) return null;

  const booleans = report.results.filter((r) => r.kind === 'boolean');
  // Package meters, primary-component meters and crypto-asset meters count
  // different things; they render apart so no row is read against the
  // wrong total.
  const primaryMeters = report.results.filter((r) => r.coverage && r.subject === 'described');
  const packageMeters = report.results.filter((r) => r.coverage && r.subject === undefined);
  const cryptoMeters = report.results.filter((r) => r.coverage && r.subject === 'crypto');
  // The note says why the primary component is missing or smaller than
  // described; every primary meter carries the same one.
  const primaryNotes = [
    ...new Set(primaryMeters.flatMap((r) => (r.subjectNote ? [r.subjectNote] : []))),
  ];
  const primaryFailing = primaryMeters.some((r) => r.coverage!.threshold !== undefined && !r.pass);
  const issueParts = [
    issues.unresolvedStructuralRefs > 0 &&
      `${issues.unresolvedStructuralRefs} unresolved external reference(s)`,
    issues.danglingLocalRefs > 0 && `${issues.danglingLocalRefs} dangling relationship target(s)`,
    issues.duplicateSpdxIds > 0 && `${issues.duplicateSpdxIds} duplicate SPDXID(s)`,
  ].filter(Boolean);

  const exportReport = () => {
    const stamp = new Date().toISOString().slice(0, 10);
    host().exportFile(
      `sbom-quality-${stamp}.md`,
      'text/markdown',
      profileReportToMarkdown(report, {
        docName: loaded.document.name,
        sourceFileName: loaded.source.fileName,
        issues,
        generatedAt: stamp,
      }),
    );
  };

  const extraBuiltins = extraBuiltinProfiles();
  // The active id may not resolve for THIS document (a catalog profile not
  // yet loaded) — the report
  // falls back to the model builtin, so the select must show that too
  // instead of rendering blank.
  const selectableIds = new Set([...extraBuiltins.map((b) => b.id), ...profiles.map((p) => p.id)]);
  const selectValue =
    activeProfileId && selectableIds.has(activeProfileId) ? activeProfileId : 'builtin';
  const sectionActions = (
    <>
      {(profiles.length > 0 || extraBuiltins.length > 0) && (
        <select
          value={selectValue}
          onChange={(e) => setActiveProfile(e.target.value === 'builtin' ? null : e.target.value)}
          className="max-w-44 rounded border border-slate-200 bg-transparent px-1 py-0.5 text-[11px] text-slate-600 outline-none focus:border-accent-400 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300"
        >
          <option value="builtin">{builtinProfileName()}</option>
          {extraBuiltins.map((b) => (
            <option key={b.id} value={b.id}>
              {b.profile.name}
            </option>
          ))}
          {profiles.map((p) => (
            <option key={p.id} value={p.id}>
              {p.profile.name}
              {originNote(p.origin)}
            </option>
          ))}
        </select>
      )}
      {activeProfileId !== null && !activeProfileId.startsWith('builtin:') && (
        <button
          type="button"
          title="Remove this imported profile"
          onClick={() => {
            removeProfile(activeProfileId);
            actions.toast('Profile removed. Back to the builtin profile', 'info');
          }}
          className="rounded px-1 text-slate-400 hover:text-red-600 dark:hover:text-red-400"
        >
          ×
        </button>
      )}
      <button
        type="button"
        title="Export this report as Markdown"
        onClick={exportReport}
        className="rounded border border-slate-200 px-1.5 py-0.5 text-[10px] text-slate-500 hover:border-accent-300 hover:text-accent-700 dark:border-slate-700 dark:text-slate-400 dark:hover:border-accent-700 dark:hover:text-accent-400"
      >
        Export
      </button>
    </>
  );

  return (
    <Section title={`Quality: ${report.profileName}`} actions={sectionActions}>
      {report.gatedFailed > 0 && (
        <p className="mb-2 text-xs text-amber-700 dark:text-amber-400">
          {report.gatedFailed} of {report.gatedPassed + report.gatedFailed} gated checks failing
        </p>
      )}
      {/* What the profile approximates and what it cannot check. Collapsed so
          it never dominates the report, present so the report is never read
          as a conformance statement. */}
      {(report.profileDescription || report.profileSpecUrl) && (
        <details className="mb-2">
          <summary className="cursor-pointer text-xs text-slate-500 hover:text-slate-700 dark:text-slate-400 dark:hover:text-slate-200">
            What this profile checks
          </summary>
          {report.profileDescription && (
            <p className="mt-1 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
              {report.profileDescription}
            </p>
          )}
          {report.profileSpecUrl && (
            <a
              href={report.profileSpecUrl}
              target="_blank"
              rel="noreferrer"
              className="mt-1 inline-block text-xs text-accent-600 hover:underline dark:text-accent-400"
            >
              Requirement source
            </a>
          )}
        </details>
      )}
      <div className="grid gap-x-8 gap-y-0.5 sm:grid-cols-2">
        {booleans.map((result) => (
          <div key={result.id} className="flex items-center gap-1.5 text-xs" title={result.actual}>
            {result.pass ? (
              <CheckIcon className="shrink-0 text-emerald-500" />
            ) : (
              <CloseIcon className="shrink-0 text-amber-500" />
            )}
            <span className={result.pass ? 'text-slate-600 dark:text-slate-300' : 'text-slate-400'}>
              {result.label}
            </span>
            {result.informational && (
              <span
                className="shrink-0 rounded bg-slate-100 px-1 text-[9px] text-slate-400 dark:bg-slate-800"
                title="Reported for the reader, never a gate"
              >
                info
              </span>
            )}
          </div>
        ))}
      </div>
      {primaryMeters.length > 0 && (
        <div className="mt-3">
          <p className={GROUP_HEADING}>Primary component (what the document describes)</p>
          <div className="space-y-1.5">
            {primaryMeters.map((result) => (
              <Meter key={result.id} result={result} />
            ))}
          </div>
          {primaryNotes.map((note) => (
            <p
              key={note}
              className={`mt-1 text-[11px] ${primaryFailing ? 'text-amber-700 dark:text-amber-400' : 'text-slate-400'}`}
            >
              {note.charAt(0).toUpperCase() + note.slice(1)}.
            </p>
          ))}
        </div>
      )}
      {packageMeters.length > 0 && (
        <div className="mt-3">
          {primaryMeters.length > 0 && <p className={GROUP_HEADING}>All components</p>}
          <div className="space-y-1.5">
            {packageMeters.map((result) => (
              <Meter key={result.id} result={result} />
            ))}
          </div>
        </div>
      )}
      {cryptoMeters.length > 0 && (
        <div className="mt-3">
          <p className={GROUP_HEADING}>
            Cryptographic assets ({formatCount(report.cryptoAssetsTotal)})
          </p>
          <div className="space-y-1.5">
            {cryptoMeters.map((result) => (
              <Meter key={result.id} result={result} />
            ))}
          </div>
          {cryptoMeters.some((result) => result.scopeNote) && (
            <p className="mt-1 text-[11px] text-slate-400">
              Rows marked (read) count assets whose algorithm class was read from the OID or the name, because the BOM states no
              algorithmFamily; hover a row for the numbers.
            </p>
          )}
        </div>
      )}
      <p className="mt-2 text-[11px] text-slate-400">
        Across {formatCount(report.packagesTotal)} package{report.packagesTotal === 1 ? '' : 's'}
        {cryptoMeters.length > 0
          ? `, ${formatCount(report.cryptoAssetsTotal)} of them cryptographic asset${report.cryptoAssetsTotal === 1 ? '' : 's'},`
          : ''}{' '}
        in this document.
        {report.noneInScope > 0
          ? ` ${report.noneInScope} meter${report.noneInScope === 1 ? '' : 's'} with nothing in scope.`
          : ''}
      </p>
      {issueParts.length > 0 && (
        <p className="mt-1 text-xs text-amber-700 dark:text-amber-400">{issueParts.join(' · ')}</p>
      )}
    </Section>
  );
}

const GROUP_HEADING = 'mb-1 text-[10px] font-medium tracking-wide text-slate-400 uppercase';

function Meter({ result }: { result: ProfileCheckResult }) {
  const { satisfied, total, percent, threshold } = result.coverage!;
  const gated = threshold !== undefined;
  // A meter whose pattern was not evaluated has no numbers to show: say so
  // instead of drawing a share the document does not have.
  const stopped = result.actual !== undefined;
  const failing = (gated && !result.pass) || stopped;
  // Why the primary is missing, or how many classes were read from the OID or the name.
  const notes = [result.subjectNote, result.scopeNote].filter((note): note is string => note !== undefined);
  return (
    <div className="grid grid-cols-[11rem_1fr_10rem] items-center gap-x-3 text-xs">
      {/* The marker sits beside the label, not inside it: a long label is cut off, the marker never is. */}
      <span
        className={`flex min-w-0 items-baseline ${failing ? 'text-amber-700 dark:text-amber-400' : 'text-slate-500 dark:text-slate-400'}`}
        title={notes.length > 0 ? `${result.label}: ${notes.join('; ')}` : result.label}
      >
        <span className="truncate">{result.label}</span>
        {result.scopeNote && (
          <span className="ml-1 shrink-0 text-[10px] text-slate-400" aria-hidden="true">
            (read)
          </span>
        )}
      </span>
      <span className="h-1.5 overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
        <span
          className={`block h-full rounded-full ${
            failing ? 'bg-amber-400/90' : percent === 100 ? 'bg-emerald-400/80' : 'bg-accent-400/80'
          }`}
          style={{ width: `${total === 0 || stopped ? 0 : percent}%` }}
        />
      </span>
      <span
        className={`text-right tabular-nums ${failing ? 'text-amber-700 dark:text-amber-400' : 'text-slate-400'}`}
        title={stopped ? result.actual : gated ? `Requires at least ${threshold}%` : undefined}
      >
        {stopped ? (
          'not evaluated'
        ) : (
          <>
            {formatCount(satisfied)}/{formatCount(total)} · {coverageShare(result)}
            {gated ? ` · ≥${threshold}%` : ''}
          </>
        )}
      </span>
    </div>
  );
}

/**
 * What the document carries where vulnerability information would go
 * (TR-03183-2 3.1 asks an SBOM to carry none). SPDX 2 documents have no
 * such place, so the row stays away there.
 */
function vulnerabilityDataLabel(doc: SbomDocument): string | undefined {
  const data = doc.vulnerabilityData;
  if (!data || doc.spec.model === 'spdx-2') return undefined;
  switch (data.state) {
    case 'none':
      return 'none';
    case 'present':
      return `${formatCount(data.entries)} ${data.entries === 1 ? 'entry' : 'entries'}`;
    case 'unreadable':
      return 'present, could not be read';
  }
}

/** Compositions rendered; a document may state up to the reader's limit of 100,000. */
const COMPOSITION_CAP = 50;
/** Members named per list; the rest are counted. */
const MEMBER_CAP = 8;

/** CycloneDX compositions: how complete the document says its assemblies and dependencies are. */
function CompositionsSection({ loaded }: { loaded: LoadedDocument }) {
  const doc = loaded.document;
  const compositions = doc.compositions ?? [];
  return (
    <Section title={`Compositions (${formatCount(compositions.length)})`}>
      {doc.compositionsUnread && (
        <p className="mb-1.5 text-xs text-amber-700 dark:text-amber-400">
          {doc.compositionsUnread === 'malformed'
            ? 'The compositions are not a list and could not be read.'
            : 'The compositions were read up to the limit of this reader; the rest is neither shown nor counted.'}
        </p>
      )}
      <div className="space-y-2">
        {compositions.slice(0, COMPOSITION_CAP).map((composition, i) => (
          <CompositionRow key={i} loaded={loaded} composition={composition} />
        ))}
      </div>
      {compositions.length > COMPOSITION_CAP && (
        <p className="pt-1 text-xs text-slate-400">
          and {formatCount(compositions.length - COMPOSITION_CAP)} more
        </p>
      )}
    </Section>
  );
}

function CompositionRow({
  loaded,
  composition,
}: {
  loaded: LoadedDocument;
  composition: CompositionStatement;
}) {
  return (
    <div className="space-y-0.5 text-xs">
      <div className="flex flex-wrap items-baseline gap-1.5">
        <Chip
          tone={
            composition.aggregate === 'complete' ? 'ok' : composition.aggregate ? 'neutral' : 'warn'
          }
        >
          {composition.aggregate ?? 'no aggregate'}
        </Chip>
        {composition.bomRef && (
          <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500">
            {composition.bomRef}
          </span>
        )}
      </div>
      <CompositionMembers label="Assemblies of" ids={composition.assemblies} loaded={loaded} />
      <CompositionMembers label="Dependencies of" ids={composition.dependencies} loaded={loaded} />
      {composition.unresolved > 0 && (
        <p className="text-slate-400 dark:text-slate-500">
          {formatCount(composition.unresolved)} reference{composition.unresolved === 1 ? '' : 's'}{' '}
          to nothing among the components of this document
        </p>
      )}
    </div>
  );
}

function CompositionMembers({
  label,
  ids,
  loaded,
}: {
  label: string;
  ids: string[];
  loaded: LoadedDocument;
}) {
  if (ids.length === 0) return null;
  return (
    <div className="flex flex-wrap items-baseline gap-x-1.5">
      <span className="text-slate-400 dark:text-slate-500">{label}</span>
      {ids.slice(0, MEMBER_CAP).map((id) => {
        const index = loaded.indexes.elementBySpdxId.get(id);
        const element = index === undefined ? undefined : loaded.document.elements[index];
        return element ? (
          <button
            key={id}
            type="button"
            onClick={() => revealElement(element.id)}
            className="text-accent-700 hover:underline dark:text-accent-400"
          >
            {element.version ? `${element.name} ${element.version}` : element.name}
          </button>
        ) : (
          <span key={id} className="font-mono text-slate-500">
            {id}
          </span>
        );
      })}
      {ids.length > MEMBER_CAP && (
        <span className="text-slate-400">and {formatCount(ids.length - MEMBER_CAP)} more</span>
      )}
    </div>
  );
}

function ExternalRefRow({
  ws,
  docId,
  docRef,
  uri,
}: {
  ws: WorkspaceState;
  docId: DocumentId;
  docRef: string;
  uri: string;
}) {
  const resolution = ws.resolutions.get(refKey(docId, docRef));
  const target =
    resolution?.status === 'resolved' ? ws.documents.get(resolution.targetDocId) : undefined;

  return (
    <div className="flex min-w-0 items-center gap-2 text-xs">
      <button
        type="button"
        className="max-w-64 shrink-0 truncate text-left font-mono text-accent-700 hover:underline dark:text-accent-400"
        title={uri}
        onClick={() =>
          selectTarget(
            target
              ? { kind: 'document', docId: target.document.id }
              : { kind: 'placeholder', owningDocId: docId, docRef, spdxId: null },
          )
        }
      >
        {docRef}
      </button>
      {target ? (
        <Chip tone="accent">
          {resolution!.status === 'resolved' ? `resolved · ${resolution!.method}` : ''}
        </Chip>
      ) : (
        <Chip
          tone={resolution?.status === 'unresolved' && resolution.structural ? 'warn' : 'neutral'}
        >
          {resolution?.status === 'unresolved' && !resolution.structural
            ? 'informational · not loaded'
            : 'not loaded'}
        </Chip>
      )}
      <span className="min-w-0 truncate text-slate-400 dark:text-slate-500" title={uri}>
        {uri}
      </span>
    </div>
  );
}
