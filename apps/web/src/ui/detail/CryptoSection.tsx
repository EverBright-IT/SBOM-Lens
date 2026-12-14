import type { CryptoElementExt, IdentitySource, LoadedDocument } from '@sbomlens/core';
import { identifyAlgorithm } from '@sbomlens/core';
import { formatCount } from '../nodeInfo';
import { selectTarget } from '../navigate';
import { FieldRow, Section } from './FieldRow';

/** How the class of an algorithm was read, in the words the detail pane shows. */
const IDENTITY_SOURCE: Record<IdentitySource, string> = {
  stated: 'stated in the BOM (algorithmFamily)',
  oid: 'read from the OID',
  name: 'read from the name',
  'oid and name': 'read from the OID and the name',
};

/** Entries shown per list (cipher suites, related assets); the parser keeps up to 256. */
const DISPLAY_LIST_MAX = 64;

/**
 * CBOM detail: what a CycloneDX cryptographic asset states, rendered only
 * when the parser attached `crypto`. Field names follow cryptoProperties;
 * nothing here judges an algorithm, that is the crypto profiles' job and
 * they cite their sources. "Identified as" says which class the profiles
 * read for an algorithm, and from where, or why none.
 */
export function CryptoSection({ name, crypto, loaded }: { name: string; crypto: CryptoElementExt; loaded: LoadedDocument }) {
  const identity = identifyAlgorithm(name, crypto);
  const a = crypto.algorithm;
  const c = crypto.certificate;
  const m = crypto.material;
  const p = crypto.protocol;
  const elementFor = (ref: string) => {
    const index = loaded.indexes.elementBySpdxId.get(ref);
    return index === undefined ? undefined : loaded.document.elements[index];
  };
  const nameOf = (ref: string) => elementFor(ref)?.name ?? ref;
  const refLink = (ref: string) => {
    const target = elementFor(ref);
    return target ? (
      <button
        type="button"
        onClick={() => selectTarget({ kind: 'element', elementId: target.id })}
        className="text-accent-700 hover:underline dark:text-accent-400"
      >
        {target.name}
      </button>
    ) : (
      <span className="font-mono">{ref}</span>
    );
  };

  return (
    <>
      <Section title={`Cryptographic asset: ${crypto.assetType ?? 'kind not stated'}`}>
        <FieldRow label="Asset type" value={crypto.assetType} />
        <FieldRow label="OID" value={crypto.oid} mono copyable />
        {identity && (
          <FieldRow
            label="Identified as"
            value={identity.identified ? `${identity.family}, ${IDENTITY_SOURCE[identity.source]}` : `not identified: ${identity.reason}`}
          />
        )}
        {a && (
          <>
            <FieldRow label="Primitive" value={a.primitive} />
            <FieldRow label="Family" value={a.family} />
            <FieldRow label="Parameter set" value={a.parameterSet} />
            <FieldRow label="Curve" value={a.ellipticCurve ?? a.curve} mono />
            <FieldRow label="Mode" value={a.mode} />
            <FieldRow label="Padding" value={a.padding} />
            <FieldRow label="Execution environment" value={a.executionEnvironment} />
            <FieldRow label="Platform" value={a.implementationPlatform} />
            <FieldRow label="Functions" value={a.cryptoFunctions?.join(', ')} />
            <FieldRow label="Certification" value={a.certificationLevel?.join(', ')} />
            <FieldRow
              label="Security level"
              value={
                a.classicalSecurityLevel !== undefined || a.nistQuantumSecurityLevel !== undefined
                  ? [
                      a.classicalSecurityLevel !== undefined ? `classical ${a.classicalSecurityLevel} bits` : undefined,
                      a.nistQuantumSecurityLevel !== undefined ? `NIST quantum category ${a.nistQuantumSecurityLevel}` : undefined,
                    ]
                      .filter(Boolean)
                      .join(' · ')
                  : undefined
              }
            />
          </>
        )}
        {c && (
          <>
            <FieldRow label="Subject" value={c.subjectName} mono copyable />
            <FieldRow label="Issuer" value={c.issuerName} mono />
            <FieldRow label="Serial number" value={c.serialNumber} mono copyable />
            <FieldRow label="Valid from" value={c.notValidBefore} />
            <FieldRow label="Valid until" value={c.notValidAfter} />
            <FieldRow label="Format" value={[c.certificateFormat, c.fileExtension].filter(Boolean).join(' · ') || undefined} />
            <FieldRow label="Lifecycle state" value={c.states?.join(', ')} />
            <FieldRow label="Fingerprint" value={c.fingerprint ? `${c.fingerprint.algorithm ?? ''} ${c.fingerprint.value ?? ''}`.trim() : undefined} mono copyable />
            <FieldRow label="Revoked" value={c.revocationDate} />
          </>
        )}
        {m && (
          <>
            <FieldRow label="Material type" value={m.type} />
            <FieldRow label="Identifier" value={m.id} mono copyable />
            <FieldRow label="Lifecycle state" value={m.state} />
            <FieldRow label="Size" value={m.size !== undefined ? `${m.size} bits` : undefined} />
            <FieldRow label="Format" value={m.format} />
            <FieldRow label="Created" value={m.creationDate} />
            <FieldRow label="Activated" value={m.activationDate} />
            <FieldRow label="Expires" value={m.expirationDate} />
            <FieldRow label="Secured by" value={m.securedBy ? [m.securedBy.mechanism, m.securedBy.algorithmRef ? `algorithm ${nameOf(m.securedBy.algorithmRef)}` : undefined].filter(Boolean).join(' · ') : undefined} />
            <FieldRow label="Fingerprint" value={m.fingerprint ? `${m.fingerprint.algorithm ?? ''} ${m.fingerprint.value ?? ''}`.trim() : undefined} mono copyable />
          </>
        )}
        {p && (
          <>
            <FieldRow label="Protocol" value={p.type} />
            <FieldRow label="Version" value={p.version} />
          </>
        )}
      </Section>

      {p?.cipherSuites && p.cipherSuites.length > 0 && (
        <Section title={`Cipher suites (${formatCount(p.cipherSuites.length)})`}>
          <div className="space-y-1">
            {p.cipherSuites.slice(0, DISPLAY_LIST_MAX).map((suite, i) => (
              <div key={i} className="text-xs">
                <span className="font-mono text-slate-700 dark:text-slate-200">{suite.name ?? '(unnamed suite)'}</span>
                {suite.identifiers && suite.identifiers.length > 0 && (
                  <span className="ml-2 font-mono text-[10px] text-slate-400">{suite.identifiers.join(',')}</span>
                )}
                {suite.algorithms && suite.algorithms.length > 0 && (
                  <div className="mt-0.5 flex flex-wrap gap-x-2 text-slate-500 dark:text-slate-400">
                    {suite.algorithms.map((ref, j) => (
                      <span key={`${j}:${ref}`}>{refLink(ref)}</span>
                    ))}
                  </div>
                )}
                {suite.tlsGroups && suite.tlsGroups.length > 0 && (
                  <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                    groups <span className="font-mono">{suite.tlsGroups.join(', ')}</span>
                  </div>
                )}
                {suite.tlsSignatureSchemes && suite.tlsSignatureSchemes.length > 0 && (
                  <div className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                    signature schemes <span className="font-mono">{suite.tlsSignatureSchemes.join(', ')}</span>
                  </div>
                )}
              </div>
            ))}
            <MoreNote shown={DISPLAY_LIST_MAX} total={p.cipherSuites.length} />
          </div>
        </Section>
      )}

      {crypto.related && crypto.related.length > 0 && (
        <Section title={`Related cryptographic assets (${formatCount(crypto.related.length)})`}>
          <div className="space-y-1">
            {crypto.related.slice(0, DISPLAY_LIST_MAX).map((rel, i) => (
              <div key={i} className="flex items-baseline gap-2 text-xs">
                <span className="shrink-0 text-slate-400 dark:text-slate-500">{rel.type}</span>
                <span className="min-w-0 break-all">{refLink(rel.ref)}</span>
              </div>
            ))}
            <MoreNote shown={DISPLAY_LIST_MAX} total={crypto.related.length} />
          </div>
        </Section>
      )}
    </>
  );
}

function MoreNote({ shown, total }: { shown: number; total: number }) {
  if (total <= shown) return null;
  return <p className="pt-1 text-xs text-slate-400">{formatCount(total - shown)} more not shown</p>;
}
