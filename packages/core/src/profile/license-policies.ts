import type { ComplianceProfile, LicensePolicy } from './model';
import { PROFILE_SCHEMA_V8 } from './model';

/**
 * Two starter lists for the licence review: where to start reading, for
 * software you ship and for a service you host. They are a starting point
 * to edit, not a policy and not legal advice: each saves as a v8 profile
 * file, and the file loads back as the user's own policy.
 *
 * By class: permissive is allowed in both; limited copyleft is reviewed for
 * shipped software and allowed for a hosted service; copyleft is denied for
 * shipped software and reviewed for a hosted service; restricted use is
 * denied in both; unclear and no statement are reviewed, as everything the
 * lists do not name.
 *
 * By identifier, three rules, and no entry that allows or that repeats what
 * the class says already:
 *
 * 1. Hosted service: a licence whose own text makes use over a network,
 *    deployment or operation a trigger for conditions on the source code or
 *    on the licence of the work sits one step above its class: denied when
 *    the class is copyleft, reviewed when it is limited copyleft. The set is
 *    the network and maximal copyleft families of Blue Oak Council, the
 *    licences choosealicense.com marks network-use-disclose, and a search of
 *    the 695 licence texts of the SPDX list, each clause read on 2026-12-18.
 *    CeCILL has no such clause; its publishers read section 5.3 that way in
 *    their FAQ, so the versions the class would let pass are reviewed.
 * 2. Shipped software: an identifier the LicenseDB files as Permissive is
 *    reviewed when its text keeps derived works under the same licence or
 *    notice, or asks for the source code, and no other list confirms it as
 *    permissive: the OFL identifiers beside OFL-1.1 and the Sendmail ones
 *    beside Sendmail-8.23, which the LicenseDB itself files as Copyleft
 *    Limited, and five found by a search of the 446 texts of the class.
 * 3. Both: JSON, whose text adds a clause on the purpose of use; the FSF
 *    lists it as not free.
 *
 * docs/licenses.md has the evidence per entry and what was checked and left
 * at its class.
 */

export type StarterListId = 'shipped' | 'hosted';

export interface StarterList {
  id: StarterListId;
  profile: ComplianceProfile;
  /** The line under the review's answer. */
  detail: string;
  /** The name the list takes when saved as a file, so that it loads back beside the starter list, not under its name. */
  fileName: string;
  savedName: string;
  savedDescription: string;
}

type Entry = { level: 'review' | 'deny'; note: string };

const review = (note: string): Entry => ({ level: 'review', note });
const deny = (note: string): Entry => ({ level: 'deny', note });

const JSON_ENTRY = review('Its text adds a clause on the purpose of use. The FSF lists it as not free; ScanCode files it as Permissive');

const EXTERNAL_DEPLOYMENT = 'Section 5, External Deployment: making the work available for use over a network is treated as distribution';
const CAL = 'Section 4: its conditions apply when the work reaches a third party over a network connection';
const EUPL = 'Article 1: giving access to the essential functionalities of the work counts as distribution or communication';
const CECILL = 'Section 5.3 as the CeCILL FAQ of its publishers reads it: access through a web site counts as distribution';
const SENDMAIL = 'Clause 1: redistribution at no charge or with the source code. ScanCode files Sendmail-8.23, with the same clause, as Copyleft Limited';
const IDENTICAL_NOTICE = 'Its text allows modified versions only under a notice identical to its own; ScanCode files it as Permissive';

const SHIPPED_POLICY: LicensePolicy = {
  classes: {
    permissive: 'allow',
    'limited-copyleft': 'review',
    copyleft: 'deny',
    restricted: 'deny',
    unclear: 'review',
    none: 'review',
  },
  licenses: {
    JSON: JSON_ENTRY,
    'OFL-*': review('Clause 5: the font and what is derived from it stay under this licence. ScanCode files OFL-1.1 as Copyleft Limited, the other OFL identifiers as Permissive'),
    Sendmail: review(SENDMAIL),
    'Sendmail-Open-Source-1.1': review(SENDMAIL),
    Latex2e: review(IDENTICAL_NOTICE),
    'Latex2e-translated-notice': review(IDENTICAL_NOTICE),
    Abstyles: review(IDENTICAL_NOTICE),
    'CERN-OHL-1.1': review('Section 3.3: modified documentation is licensed under this licence; ScanCode files it as Permissive'),
    'CERN-OHL-1.2': review('Section 3.4: modified documentation is licensed under this licence; ScanCode files it as Permissive'),
  },
};

const HOSTED_POLICY: LicensePolicy = {
  classes: {
    permissive: 'allow',
    'limited-copyleft': 'allow',
    copyleft: 'review',
    restricted: 'deny',
    unclear: 'review',
    none: 'review',
  },
  licenses: {
    'AGPL-*': deny('Section 13 of version 3 and section 2(d) of version 1 are about users who interact with the program over a network'),
    'OSL-*': deny(EXTERNAL_DEPLOYMENT),
    'NPOSL-3.0': deny(EXTERNAL_DEPLOYMENT),
    'CPAL-1.0': deny('Section 15, Network Use: making the code available for use over a network is treated as distribution'),
    'TGPPL-1.0': deny(EXTERNAL_DEPLOYMENT),
    'CAL-1.0': deny(CAL),
    'Parity-*': deny('Its text asks to contribute software that is developed, operated or run with it (7.0.0: Copyleft; 6.0.0: condition 3)'),
    'EUPL-1.1': review(EUPL),
    'EUPL-1.2': review(EUPL),
    'APSL-*': review('Sections 1 and 2.2: source code of deployed modifications. Versions 1.x count internal use as deploying, 2.0 names providing a service'),
    'RPSL-1.0': review('Sections 1.7 and 2.1(d): source code of modifications that are used to provide a service to others'),
    'RPL-*': review('Sections 1.2, 1.14 and 6.1: deploying includes internal use and serving over a network, with the source code made available'),
    'UCL-1.0': review(EXTERNAL_DEPLOYMENT),
    'CAL-1.0-Combined-Work-Exception': review(CAL),
    'CECILL-1.1': review(CECILL),
    'CECILL-2.0': review(CECILL),
    'CECILL-2.1': review(CECILL),
    JSON: JSON_ENTRY,
  },
};

export const STARTER_LISTS: readonly StarterList[] = [
  {
    id: 'shipped',
    profile: {
      schema: PROFILE_SCHEMA_V8,
      name: 'Starter list: shipped software',
      description: 'Starter list for software you ship. A starting point to edit, not legal advice.',
      checks: [],
      licensePolicy: SHIPPED_POLICY,
    },
    detail: 'Starter list for software you ship. A starting point to edit, not legal advice.',
    fileName: 'licence-policy-shipped-software.json',
    savedName: 'Licence policy for shipped software',
    savedDescription: 'Made from the starter list for software you ship. Edit the levels and entries, then load the file again. Not legal advice.',
  },
  {
    id: 'hosted',
    profile: {
      schema: PROFILE_SCHEMA_V8,
      name: 'Starter list: hosted service',
      description: 'Starter list for a hosted service. A starting point to edit, not legal advice.',
      checks: [],
      licensePolicy: HOSTED_POLICY,
    },
    detail: 'Starter list for a hosted service. A starting point to edit, not legal advice.',
    fileName: 'licence-policy-hosted-service.json',
    savedName: 'Licence policy for a hosted service',
    savedDescription: 'Made from the starter list for a hosted service. Edit the levels and entries, then load the file again. Not legal advice.',
  },
];

export function starterList(id: StarterListId): StarterList {
  return STARTER_LISTS.find((list) => list.id === id)!;
}

/**
 * The list as a profile file to edit: schema v8, a name of its own, the
 * policy as it stands. Loaded back, it is the user's own policy.
 */
export function starterListFile(id: StarterListId): string {
  const list = starterList(id);
  const profile = {
    schema: PROFILE_SCHEMA_V8,
    name: list.savedName,
    description: list.savedDescription,
    licensePolicy: list.profile.licensePolicy,
  };
  return JSON.stringify(profile, null, 2) + '\n';
}
