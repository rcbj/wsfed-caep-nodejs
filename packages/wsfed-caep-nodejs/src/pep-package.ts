// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
//
// `wsfed-caep-nodejs/pep`: the iya-pep package's own `Decision` (and the builders of what `decide`
// takes), re-exported, as each Rust library re-exports `iya_pep::Decision`. It loads iya-pep, so it
// is a subpath of its own: an application imports it only when it installed the optional package.
// The main entry never loads it.

export { access, Decision, user } from 'iya-pep';
export type { Access, Obligation, Subject } from 'iya-pep';
