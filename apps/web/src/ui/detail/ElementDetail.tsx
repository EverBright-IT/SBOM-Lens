import type {
  ArtifactStatement,
  LoadedDocument,
  Occurrence,
  SbomElement,
  WorkspaceState,
} from '@sbomlens/core';
import { OCCURRENCE_LIMITS, collectElementSubtree, dependencyFacts, makeElementId } from '@sbomlens/core';
import { useAppStore } from '../../app/store';
import { DETAIL_LIST_CAP, moreThan } from '../clip';
import { revealElement, selectTarget } from '../navigate';
import { RevealIcon } from '../icons';
import { formatCount } from '../nodeInfo';
import { CopyButton, FieldRow, Section } from './FieldRow';
import { CryptoSection } from './CryptoSection';
import { PropertiesSection } from './PropertiesSection';
import { RelationshipList } from './RelationshipList';
import { VexElementSection } from './VexSection';
import { AcceptanceElementSection } from './AcceptanceSection';
import { docsFor, elementIdLabel } from './specDocs';

const FILE_LIST_CAP = 200;

export function ElementDetail({
  ws,
  element,
  loaded,
  hasTreePath,
}: {
  ws: WorkspaceState;
  element: SbomElement;
  loaded: LoadedDocument;
  hasTreePath: boolean;
}) {
  const containedFiles = filesContained(loaded, element);
  const D = docsFor(loaded.document);
  const P = D.package;
  const F = D.file;
  const isFile = element.kind === 'file';
  // Memoized per document in the core: one pass over the relationships and
  // compositions, then a lookup per element.
  const dependencies =
    element.kind === 'package' ? dependencyFacts(loaded.document).get(element.spdxId) : undefined;

  return (
    <div className="space-y-3">
      <Section title="Details">
        <FieldRow label="Version" value={element.version} info={P.versionInfo} />
        <FieldRow label="Purpose" value={element.purpose} info={P.primaryPackagePurpose} />
        <FieldRow label="Supplier" value={element.supplier} info={P.supplier} />
        <FieldRow
          label="Supplier country"
          value={element.supplierCountry}
          info={P.supplierCountry}
        />
        <FieldRow label="Originator" value={element.originator} info={P.originator} />
        <FieldRow
          label="Originator country"
          value={element.originatorCountry}
          info={P.originatorCountry}
        />
        <FieldRow
          label="Download location"
          value={element.downloadLocation}
          mono
          info={P.downloadLocation}
        />
        <FieldRow
          label="License concluded"
          value={element.licenseConcluded}
          info={(isFile ? F : P).licenseConcluded}
        />
        <FieldRow
          label="License declared"
          value={element.licenseDeclared}
          info={P.licenseDeclared}
        />
        <FieldRow
          label="Copyright"
          value={element.copyright}
          info={(isFile ? F : P).copyrightText}
        />
        {element.kind === 'package' && (
          <FieldRow
            label="Dependencies"
            value={dependencies?.stated ? 'enumerated' : 'not enumerated'}
          />
        )}
        <FieldRow label="Completeness" value={dependencies?.completeness.join(', ') || undefined} />
        <FieldRow label="Description" value={element.description} info={P.description} />
        <FieldRow label="Comment" value={element.comment} info={(isFile ? F : P).comment} />
        <FieldRow
          label={elementIdLabel(loaded.document, element)}
          value={element.spdxId}
          mono
          copyable
          info={P.SPDXID}
        />
        <FieldRow label="Document" value={loaded.document.name} />
      </Section>

      <VexElementSection elementId={element.id} />
      {isFile && <AcceptanceElementSection elementId={element.id} />}
      {element.crypto && <CryptoSection name={element.name} crypto={element.crypto} loaded={loaded} />}

      {element.purl && (
        <Section title="Package URL">
          <div className="flex items-center gap-1 font-mono text-xs break-all text-accent-700 dark:text-accent-400">
            {element.purl}
            <CopyButton text={element.purl} />
          </div>
        </Section>
      )}

      {element.externalRefs && element.externalRefs.length > 0 && (
        <Section
          title={`External references (${element.externalRefs.length})`}
          info={P.externalRefs}
        >
          <div className="space-y-1">
            {element.externalRefs.slice(0, DETAIL_LIST_CAP).map((ref, i) => (
              <div key={i} className="flex items-baseline gap-2 text-xs">
                <span className="shrink-0 text-slate-400 dark:text-slate-500">{ref.type}</span>
                <span className="min-w-0 font-mono break-all text-slate-600 dark:text-slate-300">
                  {ref.locator}
                </span>
                <CopyButton text={ref.locator} />
              </div>
            ))}
            {element.externalRefs.length > DETAIL_LIST_CAP && (
              <p className="text-xs text-slate-400">{moreThan(DETAIL_LIST_CAP, element.externalRefs.length)}; the Source tab has them all</p>
            )}
          </div>
        </Section>
      )}

      {element.checksums && element.checksums.length > 0 && (
        <Section title="Checksums" info={(isFile ? F : P).checksums}>
          {element.checksums.slice(0, DETAIL_LIST_CAP).map((c, i) => (
            <div key={i} className="flex items-baseline gap-2 font-mono text-xs">
              <span className="w-16 shrink-0 text-slate-400 dark:text-slate-500">
                {c.algorithm}
              </span>
              <span className="break-all text-slate-600 dark:text-slate-300">{c.value}</span>
              <CopyButton text={c.value} />
            </div>
          ))}
          {element.checksums.length > DETAIL_LIST_CAP && (
            <p className="text-xs text-slate-400">{moreThan(DETAIL_LIST_CAP, element.checksums.length)}; the Source tab has them all</p>
          )}
        </Section>
      )}

      {element.artifacts && element.artifacts.length > 0 && (
        <Section title={`Artifacts (${element.artifacts.length})`}>
          <div className="space-y-2">
            {element.artifacts.map((artifact, i) => (
              <ArtifactRow key={i} artifact={artifact} loaded={loaded} />
            ))}
          </div>
        </Section>
      )}

      {(element.occurrences !== undefined || element.occurrencesStated !== undefined) && (
        <OccurrencesSection occurrences={element.occurrences ?? []} stated={element.occurrencesStated} />
      )}

      {(element.properties !== undefined || element.propertiesStated !== undefined) && (
        <PropertiesSection title="Properties" properties={element.properties ?? []} stated={element.propertiesStated} />
      )}


      <RelationshipList ws={ws} loaded={loaded} spdxId={element.spdxId} />

      {containedFiles.length > 0 && (
        <Section title={`Files (${containedFiles.length})`}>
          <div className="max-h-64 space-y-px overflow-auto">
            {containedFiles.slice(0, FILE_LIST_CAP).map((file) => (
              <button
                key={file.spdxId}
                type="button"
                onClick={() => selectTarget({ kind: 'element', elementId: file.id })}
                className="block w-full truncate text-left font-mono text-xs text-slate-500 hover:text-accent-700 dark:text-slate-400 dark:hover:text-accent-400"
              >
                {file.name}
              </button>
            ))}
            {containedFiles.length > FILE_LIST_CAP && (
              <p className="pt-1 text-xs text-slate-400">
                and {containedFiles.length - FILE_LIST_CAP} more (use search to narrow down)
              </p>
            )}
          </div>
        </Section>
      )}

      <div className="flex flex-wrap gap-2">
        {element.kind === 'package' && (
          <SubtreeInventoryButton ws={ws} element={element} loaded={loaded} />
        )}
        {!hasTreePath && (
          <button
            type="button"
            onClick={() => revealElement(makeElementId(loaded.document.id, element.spdxId))}
            className="inline-flex items-center gap-1.5 rounded border border-slate-200 px-2 py-1 text-xs text-slate-600 hover:border-accent-300 hover:text-accent-700 dark:border-slate-700 dark:text-slate-300 dark:hover:border-accent-700 dark:hover:text-accent-400"
          >
            <RevealIcon /> Reveal in tree
          </button>
        )}
      </div>
    </div>
  );
}

/** A distribution or source artifact of a component: where it is, how it hashes, what it is. */
/** Entries shown per list of an artifact; the parser keeps up to 16 locations and purposes and 64 hashes. */
const ARTIFACT_LIST_CAP = 8;

function ArtifactRow({
  artifact,
  loaded,
}: {
  artifact: ArtifactStatement;
  loaded: LoadedDocument;
}) {
  const index =
    artifact.spdxId === undefined ? undefined : loaded.indexes.elementBySpdxId.get(artifact.spdxId);
  const element = index === undefined ? undefined : loaded.document.elements[index];
  const name = artifact.name ?? element?.name;
  return (
    <div className="space-y-0.5 text-xs">
      <div className="flex flex-wrap items-baseline gap-2">
        <span className="w-20 shrink-0 text-slate-400 dark:text-slate-500">{artifact.role}</span>
        {element ? (
          <button
            type="button"
            onClick={() => selectTarget({ kind: 'element', elementId: element.id })}
            className="min-w-0 text-left break-all text-accent-700 hover:underline dark:text-accent-400"
          >
            {name ?? element.spdxId}
          </button>
        ) : (
          name && (
            <span className="min-w-0 break-all text-slate-600 dark:text-slate-300">{name}</span>
          )
        )}
        {artifact.purposes?.slice(0, ARTIFACT_LIST_CAP).map((purpose, i) => (
          <span
            key={i}
            className="shrink-0 rounded bg-slate-100 px-1 text-[10px] text-slate-500 dark:bg-slate-800 dark:text-slate-400"
            title={
              artifact.marked
                ? 'Additional purpose, marked as the BSI properties'
                : 'Additional purpose'
            }
          >
            {purpose}
          </span>
        ))}
        <MoreCount total={artifact.purposes?.length ?? 0} />
      </div>
      {artifact.locators?.slice(0, ARTIFACT_LIST_CAP).map((locator, i) => (
        <div key={i} className="flex items-baseline gap-2 pl-22">
          <span className="min-w-0 font-mono break-all text-slate-600 dark:text-slate-300">
            {locator}
          </span>
          <CopyButton text={locator} />
        </div>
      ))}
      {(artifact.locators?.length ?? 0) > ARTIFACT_LIST_CAP && (
        <p className="pl-22">
          <MoreCount total={artifact.locators!.length} />
        </p>
      )}
      {artifact.checksums?.slice(0, ARTIFACT_LIST_CAP).map((c, i) => (
        <div key={i} className="flex items-baseline gap-2 pl-22 font-mono">
          <span className="w-16 shrink-0 text-slate-400 dark:text-slate-500">{c.algorithm}</span>
          <span className="min-w-0 break-all text-slate-600 dark:text-slate-300">{c.value}</span>
          <CopyButton text={c.value} />
        </div>
      ))}
      {(artifact.checksums?.length ?? 0) > ARTIFACT_LIST_CAP && (
        <p className="pl-22">
          <MoreCount total={artifact.checksums!.length} />
        </p>
      )}
    </div>
  );
}

/** "and N more" past ARTIFACT_LIST_CAP entries; nothing below it. */
function MoreCount({ total }: { total: number }) {
  if (total <= ARTIFACT_LIST_CAP) return null;
  return (
    <span className="text-slate-400 dark:text-slate-500">and {total - ARTIFACT_LIST_CAP} more</span>
  );
}

function SubtreeInventoryButton({
  ws,
  element,
  loaded,
}: {
  ws: WorkspaceState;
  element: SbomElement;
  loaded: LoadedDocument;
}) {
  const actions = useAppStore((s) => s.actions);
  return (
    <button
      type="button"
      title="Filter the Inventory to this package and everything reachable below it, across resolved sub-SBOM boundaries"
      onClick={() => {
        const rootId = makeElementId(loaded.document.id, element.spdxId);
        const { ids, capped } = collectElementSubtree(ws, rootId);
        const rootLabel = element.version ? `${element.name} ${element.version}` : element.name;
        actions.setInventoryScope({ rootId, rootLabel, ids, capped });
        actions.setView('inventory');
        actions.toast(
          `Inventory scoped to ${ids.size} sub-component${ids.size === 1 ? '' : 's'} of ${rootLabel}` +
            (capped ? ' (capped)' : ''),
          'info',
        );
      }}
      className="rounded border border-slate-200 px-2 py-1 text-xs text-slate-600 hover:border-accent-300 hover:text-accent-700 dark:border-slate-700 dark:text-slate-300 dark:hover:border-accent-700 dark:hover:text-accent-400"
    >
      Show sub-components in Inventory
    </button>
  );
}

function filesContained(loaded: LoadedDocument, element: SbomElement): SbomElement[] {
  if (element.kind !== 'package') return [];
  const edges = loaded.indexes.outgoing.get(element.spdxId) ?? [];
  const files: SbomElement[] = [];
  for (const edge of edges) {
    if (edge.type !== 'CONTAINS' || edge.to.kind !== 'local') continue;
    const index = loaded.indexes.elementBySpdxId.get(edge.to.spdxId);
    if (index === undefined) continue;
    const target = loaded.document.elements[index]!;
    if (target.kind === 'file') files.push(target);
  }
  return files;
}

/**
 * Where the BOM says the component was found (CycloneDX evidence.occurrences):
 * a path with line and offset, or a URI such as filesystem:///..., container://
 * or tcp://host:port. Shown as text, never as a link: the location comes from
 * the document. `stated` is set when the BOM states more than the reader
 * kept, which may be none of them: the section then still says how many.
 */
function OccurrencesSection({ occurrences, stated }: { occurrences: Occurrence[]; stated: number | undefined }) {
  const count = stated !== undefined ? `${formatCount(occurrences.length)} of ${formatCount(stated)}` : formatCount(occurrences.length);
  return (
    <Section title={`Occurrences (${count})`}>
      {occurrences.length > 0 && (
        <div className="max-h-64 space-y-1 overflow-auto">
          {occurrences.map((occurrence, i) => (
            <div key={i} className="text-xs">
              <span className="font-mono break-all text-slate-600 dark:text-slate-300">
                {occurrence.location}
                {occurrence.line !== undefined ? `:${occurrence.line}` : ''}
                {occurrence.offset !== undefined ? `:${occurrence.offset}` : ''}
              </span>
              {(occurrence.symbol !== undefined || occurrence.additionalContext !== undefined) && (
                <div className="font-mono text-[11px] break-all text-slate-400 dark:text-slate-500">
                  {[occurrence.symbol, occurrence.additionalContext].filter(Boolean).join(' · ')}
                </div>
              )}
            </div>
          ))}
        </div>
      )}
      {stated !== undefined && (
        <p className="pt-1 text-xs text-slate-400">
          The BOM states {formatCount(stated)}; {occurrences.length === 0 ? 'none is' : `${formatCount(occurrences.length)} ${occurrences.length === 1 ? 'is' : 'are'}`}{' '}
          shown. The reader keeps at most {formatCount(OCCURRENCE_LIMITS.perElement)} per component and{' '}
          {formatCount(OCCURRENCE_LIMITS.perDocument)} per document, and leaves out a location longer than{' '}
          {formatCount(OCCURRENCE_LIMITS.locationMax)} characters.
        </p>
      )}
    </Section>
  );
}
