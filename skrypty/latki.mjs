#!/usr/bin/env node
// Łatki bezpieczeństwa – część obliczeniowa wspólnego workflow (.github/workflows/poprawka.yml).
//
//   node skrypty/latki.mjs przygotuj <katalog roboczy>
//
// Uruchamiany w katalogu głównym repozytorium aplikacji. Kolejno:
//   1. znajduje pliki blokad śledzone w gicie (composer.lock, package-lock.json – także w podkatalogach),
//   2. robi audyt (composer audit / npm audit) i pomija paczki, którymi zajmuje się już otwarty PR,
//   3. aktualizuje WYŁĄCZNIE pliki blokad, tylko podatne paczki i to, czego wymagają, w zakresach
//      z composer.json / package.json (bez nowych wersji głównych), z karencją nowych wersji
//      (MIN_AGE_HOURS) – paczki się nie instalują, ich skrypty się nie wykonują,
//   4. robi audyt ponownie i ocenia wynik osobno dla każdego pliku blokady: zmiany, które nic nie
//      poprawiły, wprowadziły nową podatność albo wciągnęły zbyt świeżą wersję – cofa,
//   5. dla podatności, które zostały, sprawdza, czy poprawka istnieje, tylko jest jeszcze w karencji
//      (poczeka do kolejnego przebiegu), czy potrzebny jest człowiek (brak poprawki w zakresie wersji),
//   6. zapisuje opis PR-a, wiadomość commita i listę do zgłoszenia oraz wyjścia do $GITHUB_OUTPUT.
// Gałąź, commit, PR, testy, scalenie i wdrożenie robi workflow.
//
// Zmienne środowiska:
//   BASE            gałąź docelowa PR-a (domyślnie main; inna = przebieg testowy, bez auto-scalenia)
//   AUTOMERGE       "true" = auto-scalenie włączone w aplikacji (zmienna repozytorium LATKI_AUTOSCALANIE)
//   MIN_AGE_HOURS   karencja nowych wersji w godzinach (domyślnie 24, 0 = bez karencji)
//   LATKI_KATALOGI  zamiast wykrywania: lista "composer:backend npm:frontend npm:." (rozdzielona spacjami)
//   GH_TOKEN/GH_REPO dla "gh pr list" (lista otwartych PR-ów); lokalnie bez gh lista jest pusta
// Lokalnie, bez GITHUB_OUTPUT, wyjścia są wypisywane na ekran.

import { spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { posix } from 'node:path';
import { pathToFileURL } from 'node:url';

export const MAIN = 'main';
export const LABEL = 'security-autofix';
export const MARKER = 'security-autofix-packages';
const LOCK = { composer: 'composer.lock', npm: 'package-lock.json' };
const MANIFEST = { composer: 'composer.json', npm: 'package.json' };
const ECO_LABEL = { composer: 'Composer', npm: 'npm' };
// Nazwa paczki composera (jak w schemacie composer.json) – tylko takie trafiają do wiersza poleceń
const COMPOSER_NAME = /^[a-z0-9]([_.-]?[a-z0-9]+)*\/[a-z0-9](([_.]|-{1,2})?[a-z0-9]+)*$/;
// Identyfikatory advisory: GitHub, CVE, Packagist
const ADVISORY_ID = /\b(GHSA(?:-[a-z0-9]{4}){3}|CVE-\d{4}-\d{4,}|PKSA(?:-[a-z0-9]{4}){3})\b/gi;
const NPM_REGISTRY = 'https://registry.npmjs.org';
const HOUR_MS = 3_600_000;
const MAX_LIST = 50;

const env = process.env;
const BASE = env.BASE || MAIN;
const MIN_AGE_HOURS = Number.isFinite(Number(env.MIN_AGE_HOURS)) && env.MIN_AGE_HOURS !== '' ? Number(env.MIN_AGE_HOURS) : 24;
const CUTOFF = new Date(Date.now() - MIN_AGE_HOURS * HOUR_MS);
const IN_ACTIONS = env.GITHUB_ACTIONS === 'true';
const RUN_URL = env.GITHUB_RUN_ID
    ? `${env.GITHUB_SERVER_URL}/${env.GITHUB_REPOSITORY}/actions/runs/${env.GITHUB_RUN_ID}`
    : '(uruchomienie lokalne)';

// ---------------------------------------------------------------- pomocnicze

function run(command, args, cwd = '.', extraEnv = {}) {
    const result = spawnSync(command, args, {
        cwd,
        encoding: 'utf8',
        maxBuffer: 256 * 1024 * 1024,
        env: { ...env, ...extraEnv },
        shell: process.platform === 'win32', // npm.cmd i composer.bat przy uruchomieniu lokalnym
    });
    if (result.error) throw result.error;
    return result;
}

export function parseJson(text, what) {
    try {
        return JSON.parse(text);
    } catch {
        throw new Error(`${what}: niepoprawny JSON – polecenie się nie wykonało?\n${String(text).slice(0, 800)}`);
    }
}

const readJsonFile = (path) => parseJson(readFileSync(path, 'utf8'), path);

function setOutput(name, value) {
    const text = String(value ?? '');
    if (!env.GITHUB_OUTPUT) {
        console.log(`[wyjście] ${name}=${text.length > 300 ? `${text.slice(0, 300)}…` : text}`);
        return;
    }
    const delimiter = `EOF_${randomUUID()}`;
    appendFileSync(env.GITHUB_OUTPUT, `${name}<<${delimiter}\n${text}\n${delimiter}\n`);
}

function stepSummary(markdown) {
    if (env.GITHUB_STEP_SUMMARY) appendFileSync(env.GITHUB_STEP_SUMMARY, `${markdown}\n`);
}

const escapeRe = (text) => text.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
export const unique = (items) => [...new Set(items)];

// Tekst z zewnątrz (tytuły advisory) w Markdownie: bez łamania tabeli, wzmianek @ i HTML
export function md(text) {
    return String(text ?? '')
        .replace(/\s+/g, ' ')
        .replace(/[|]/g, '\\|')
        .replace(/</g, '&lt;')
        .replace(/@/g, '@\u200b')
        .trim();
}

const code = (text) => `\`${String(text).replace(/`/g, "'")}\``;
// Kod w komórce tabeli – "|" trzeba uciec nawet wewnątrz `...` (np. zakres ">=7,<7.19|>=8,<8.8.1")
const cellCode = (text) => code(text).replace(/\|/g, '\\|');

// 1 paczka, 2 paczki, 5 paczek, 22 paczki
export function packages(n) {
    const tens = n % 100;
    const ones = n % 10;
    if (n === 1) return '1 paczka';
    if (ones >= 2 && ones <= 4 && (tens < 12 || tens > 14)) return `${n} paczki`;
    return `${n} paczek`;
}

const where = (dir) => (dir === '.' ? 'katalog główny' : dir);
const lockPath = (m) => posix.join(m.dir, LOCK[m.eco]);

// ---------------------------------------------------------------- pliki blokad

// "composer:backend npm:frontend npm:." albo wykrycie z listy plików śledzonych w gicie
export function manifestsFrom(trackedFiles, override = '') {
    const found = [];
    if (override.trim()) {
        for (const item of override.trim().split(/\s+/)) {
            const [eco, dir = '.'] = item.split(':');
            if (!LOCK[eco]) throw new Error(`LATKI_KATALOGI: nieznany ekosystem "${eco}" (dozwolone: composer, npm)`);
            found.push({ eco, dir: posix.normalize(dir || '.').replace(/(.)\/+$/, '$1') });
        }
    } else {
        for (const file of trackedFiles) {
            if (/(^|\/)(node_modules|vendor)\//.test(file)) continue;
            const name = posix.basename(file);
            const eco = Object.keys(LOCK).find((e) => LOCK[e] === name);
            if (eco) found.push({ eco, dir: posix.dirname(file) });
        }
    }
    return found
        .filter((m) => !m.dir.startsWith('..') && !posix.isAbsolute(m.dir))
        .map((m) => ({ ...m, key: `${m.eco}:${m.dir}` }))
        .sort((a, b) => a.key.localeCompare(b.key));
}

function detectManifests() {
    const tracked = run('git', ['ls-files', '-z', '--', '*composer.lock', '*package-lock.json']);
    if (tracked.status !== 0) throw new Error(`git ls-files: ${tracked.stderr}`);
    return manifestsFrom(tracked.stdout.split('\0').filter(Boolean), env.LATKI_KATALOGI ?? '').filter((m) => {
        const ok = existsSync(posix.join(m.dir, MANIFEST[m.eco])) && existsSync(lockPath(m));
        if (!ok) console.log(`::warning::${m.key}: brak ${MANIFEST[m.eco]} albo ${LOCK[m.eco]} – pomijam`);
        return ok;
    });
}

// ---------------------------------------------------------------- audyty

function advisoryIds(...values) {
    const ids = new Set();
    for (const value of values) {
        for (const match of JSON.stringify(value ?? '').matchAll(ADVISORY_ID)) ids.add(match[1].toUpperCase());
    }
    return [...ids];
}

// Do wyświetlenia: GHSA, potem CVE, potem identyfikator Packagist/npm (zapis jak na GitHubie: GHSA-jxpx-…)
function displayId(ids, fallback) {
    const id = ids.find((i) => i.startsWith('GHSA')) ?? ids.find((i) => i.startsWith('CVE')) ?? String(fallback ?? '?');
    return /^(GHSA|PKSA)-/.test(id) ? `${id.slice(0, 5)}${id.slice(5).toLowerCase()}` : id;
}

// composer audit --format=json: {"advisories": {"paczka": [ {...}, ... ]}} albo "advisories": [] gdy pusto
export function parseComposerAudit(data, dir = '.') {
    if (!data || typeof data !== 'object' || !('advisories' in data)) {
        throw new Error(`composer audit (${where(dir)}): brak klucza "advisories" – audyt się nie wykonał?`);
    }
    const out = [];
    for (const [name, list] of Object.entries(data.advisories ?? {})) {
        // Lista bywa obiektem {"0": ..., "2": ...}, gdy część advisory jest ignorowana
        for (const a of Object.values(list ?? {})) {
            const ids = advisoryIds(a.advisoryId, a.cve, a.link, a.sources);
            out.push({
                eco: 'composer',
                dir,
                pkg: a.packageName || name,
                id: displayId(ids, a.advisoryId),
                ids,
                title: a.title ?? '',
                url: a.link || `https://packagist.org/security-advisories/${a.advisoryId}`,
                severity: a.severity || '?',
                affected: a.affectedVersions ?? '',
                fix: '',
            });
        }
    }
    return out;
}

// npm audit --json (auditReportVersion 2): advisory są w "via" jako obiekty; napisy w "via" to tylko
// zależność od innej podatnej paczki
export function parseNpmAudit(data, dir = '.') {
    if (data?.error) throw new Error(`npm audit (${where(dir)}): ${data.error.summary || data.error.code || JSON.stringify(data.error)}`);
    if (!data || typeof data.vulnerabilities !== 'object') {
        throw new Error(`npm audit (${where(dir)}): brak klucza "vulnerabilities" – audyt się nie wykonał?`);
    }
    const out = [];
    const seen = new Set();
    for (const [name, vuln] of Object.entries(data.vulnerabilities)) {
        for (const via of vuln.via ?? []) {
            if (!via || typeof via !== 'object') continue;
            const pkg = via.name || name;
            const key = `${pkg} ${via.url || via.source}`;
            if (seen.has(key)) continue;
            seen.add(key);
            const ids = advisoryIds(via.url, via.cve);
            const fix = data.vulnerabilities[pkg]?.fixAvailable;
            out.push({
                eco: 'npm',
                dir,
                pkg,
                id: displayId(ids, via.source),
                ids,
                title: via.title ?? '',
                url: via.url ?? '',
                severity: via.severity || '?',
                affected: via.range ?? '',
                fix:
                    fix === false
                        ? 'brak wydanej poprawki'
                        : fix?.isSemVerMajor
                          ? `poprawka tylko w nowej wersji głównej (${fix.name}@${fix.version})`
                          : '',
            });
        }
    }
    return out;
}

function audit(m) {
    if (m.eco === 'composer') {
        const r = run('composer', ['audit', '--locked', '--format=json', '--abandoned=ignore', '--no-interaction', '--no-ansi'], m.dir);
        return parseComposerAudit(parseJson(r.stdout, `composer audit (${where(m.dir)}) ${r.stderr}`), m.dir);
    }
    const r = run('npm', ['audit', '--json'], m.dir);
    return parseNpmAudit(parseJson(r.stdout, `npm audit (${where(m.dir)}) ${r.stderr}`), m.dir);
}

export const advisoryKey = (a) => `${a.eco} ${a.dir} ${a.pkg} ${a.url || a.id}`;
const pkgsOf = (advisories) => unique(advisories.map((a) => a.pkg));

// ---------------------------------------------------------------- otwarte PR-y

const isAutofix = (pr) => (pr.labels ?? []).some((l) => l.name === LABEL);

// Paczki ze znacznika w opisie PR-a: <!-- security-autofix-packages: composer:a/b npm:c -->
export function markerPackages(body) {
    const match = new RegExp(`<!--\\s*${MARKER}:([^>]*)-->`).exec(body ?? '');
    return new Set((match?.[1] ?? '').split(/\s+/).filter(Boolean));
}

// Pełna nazwa paczki jako osobne słowo (np. "Bump guzzlehttp/guzzle from 8.7.0 to 8.8.1"),
// ale nie fragment innej nazwy (lodash ≠ lodash.merge, lodash-es)
function mentions(text, pkg) {
    return new RegExp(`(^|[\\s(\\[{'"\`])${escapeRe(pkg)}($|[\\s)\\]}'"\`,:;!?@])`, 'i').test(text ?? '');
}

// Gałęzie poprawek: dependabot/<ekosystem>/<pełna nazwa>-<wersja>, ręczne security/<krótka nazwa>-…
function branchMentions(branch, pkg) {
    if (!branch) return false;
    if (branch.startsWith('dependabot/')) {
        return new RegExp(`/${escapeRe(pkg.replace(/^@/, ''))}-\\d`, 'i').test(branch);
    }
    if (branch.startsWith('security/')) {
        const short = pkg.slice(pkg.lastIndexOf('/') + 1);
        return new RegExp(`(^|[/_.-])${escapeRe(short)}($|[/_.-])`, 'i').test(branch);
    }
    return false;
}

// Otwarte PR-y, które już zajmują się paczką. Liczą się tylko gałęzie z tego repozytorium
// (PR z forka może mieć dowolny tytuł). Nasze PR-y (etykieta security-autofix) – według znacznika,
// pozostałe (Dependabot, ręczne) – nazwa paczki w tytule lub nazwie gałęzi albo każde z jej
// advisory wymienione w tytule. Treść opisu się nie liczy: zwykłe PR-y często wspominają
// o podatnościach, których nie poprawiają.
export function coveringPrs(eco, pkg, advisories, prs) {
    const own = prs.filter((pr) => !pr.isCrossRepository);
    const direct = own.filter((pr) =>
        isAutofix(pr) ? markerPackages(pr.body).has(`${eco}:${pkg}`) : mentions(pr.title, pkg) || branchMentions(pr.headRefName, pkg),
    );
    if (direct.length) return direct;

    const byId = advisories.map((a) => own.filter((pr) => !isAutofix(pr) && a.ids.some((id) => (pr.title ?? '').toUpperCase().includes(id))));
    return byId.length && byId.every((list) => list.length) ? unique(byId.flat()) : [];
}

function openPrs() {
    const r = spawnSync('gh', ['pr', 'list', '--state', 'open', '--base', BASE, '--limit', '200', '--json', 'number,title,body,labels,headRefName,isCrossRepository,url'], {
        encoding: 'utf8',
        maxBuffer: 64 * 1024 * 1024,
        shell: process.platform === 'win32',
    });
    if (r.error || r.status !== 0) {
        // W GitHub Actions bez listy PR-ów nie wiemy, co jest już poprawiane – lepiej przerwać niż dublować
        if (IN_ACTIONS) throw new Error(`gh pr list: ${r.error?.message ?? r.stderr}`);
        console.log('Lokalnie: brak gh albo dostępu – lista otwartych PR-ów pusta.');
        return [];
    }
    return parseJson(r.stdout, 'gh pr list');
}

// ---------------------------------------------------------------- wersje

function parseVersion(version) {
    const match = /^v?(\d+)\.(\d+)(?:\.(\d+))?/.exec(String(version ?? '').trim());
    return match ? { major: +match[1], minor: +match[2], patch: +(match[3] ?? 0) } : null;
}

// Linia zgodności wg semver: 2.x.x albo – dla wersji 0.x – 0.minor (0.21 → 0.22 może psuć API)
const line = (v) => (v.major > 0 ? `${v.major}` : `0.${v.minor}`);

export const RANK = { patch: 0, minor: 1, unknown: 2, major: 3, added: 4, removed: 5 };
const KIND_LABEL = {
    patch: 'patch',
    minor: 'minor',
    major: '**MAJOR**',
    added: '**nowa paczka**',
    removed: '**usunięta**',
    unknown: '**nierozpoznana**',
};

// Rodzaj zmiany wersji (z listy wersji przed → po; npm może mieć kilka kopii jednej paczki)
export function classify(from, to) {
    if (!from.length) return 'added';
    if (!to.length) return 'removed';
    const before = from.map(parseVersion);
    const after = to.map(parseVersion);
    if (before.includes(null) || after.includes(null)) return 'unknown';
    let kind = 'patch';
    for (const v of after) {
        const sameLine = before.filter((b) => line(b) === line(v));
        if (!sameLine.length) return 'major';
        if (!sameLine.some((b) => b.minor === v.minor)) kind = 'minor';
    }
    return kind;
}

// nazwa → { versions: [...], times: {wersja: data publikacji} } (czasy tylko z composer.lock)
export function composerVersions(lock) {
    const map = new Map();
    for (const p of [...(lock.packages ?? []), ...(lock['packages-dev'] ?? [])]) {
        map.set(p.name, { versions: [p.version], times: { [p.version]: p.time ?? null } });
    }
    return map;
}

// package-lock.json v2/v3: "packages" → "node_modules/a/node_modules/b": {version}
export function npmVersions(lock) {
    const map = new Map();
    for (const [path, p] of Object.entries(lock.packages ?? {})) {
        if (!path || p.link || !p.version) continue;
        const at = path.lastIndexOf('node_modules/');
        const name = p.name ?? (at >= 0 ? path.slice(at + 'node_modules/'.length) : path);
        const entry = map.get(name) ?? { versions: [], times: {} };
        entry.versions = unique([...entry.versions, p.version]);
        map.set(name, entry);
    }
    return map;
}

export function diffVersions(eco, before, after) {
    const changes = [];
    for (const name of unique([...before.keys(), ...after.keys()])) {
        const from = [...(before.get(name)?.versions ?? [])].sort();
        const to = [...(after.get(name)?.versions ?? [])].sort();
        if (from.join() === to.join()) continue;
        changes.push({ eco, name, from, to, kind: classify(from, to), times: after.get(name)?.times ?? {} });
    }
    return changes;
}

const versionsOf = (m, lockText) => (m.eco === 'composer' ? composerVersions : npmVersions)(parseJson(lockText, lockPath(m)));

// Daty publikacji nowych wersji: composer.lock ma je w polu "time", npm – z rejestru
async function publishTimes(m, change) {
    const fresh = change.to.filter((v) => !change.from.includes(v));
    if (m.eco === 'composer') return fresh.map((v) => ({ version: v, time: change.times[v] ?? null }));
    const response = await fetch(`${NPM_REGISTRY}/${change.name.replace('/', '%2F')}`);
    if (!response.ok) throw new Error(`Rejestr npm: ${change.name} – HTTP ${response.status}`);
    const times = (await response.json()).time ?? {};
    return fresh.map((v) => ({ version: v, time: times[v] ?? null }));
}

// Zmienione paczki z wersją młodszą niż karencja (albo bez daty) – menedżer pakietów ją zignorował
async function tooYoung(m, changes) {
    if (MIN_AGE_HOURS <= 0) return [];
    const young = [];
    for (const change of changes) {
        for (const { version, time } of await publishTimes(m, change)) {
            if (!time || new Date(time) > CUTOFF) young.push({ name: change.name, version, time });
        }
    }
    return young;
}

// ---------------------------------------------------------------- aktualizacja

function snapshot(m) {
    return Object.fromEntries([LOCK[m.eco], MANIFEST[m.eco]].map((f) => [f, readFileSync(posix.join(m.dir, f), 'utf8')]));
}

function restore(m, saved) {
    for (const [file, content] of Object.entries(saved)) writeFileSync(posix.join(m.dir, file), content);
}

function changedFiles(m, saved) {
    return Object.keys(saved).filter((f) => readFileSync(posix.join(m.dir, f), 'utf8') !== saved[f]).map((f) => posix.join(m.dir, f));
}

// -W: także zależności tych paczek; -m: zależności tylko wtedy, gdy to konieczne.
// --no-install --no-scripts --no-plugins: zmienia się tylko composer.lock, kod paczek się nie wykonuje.
// Composer ≥ 2.9 sam pomija wersje z podatnościami; karencję przekazuje COMPOSER_POLICY_COOLDOWN_PERIOD
// (Composer 2.11+; starszy ją pominie – wtedy łapie to tooYoung).
function composerUpdate(m, names, { cooldown, noBlocking = false }) {
    const args = ['update', ...names, '--with-all-dependencies', '--minimal-changes', '--no-install', '--no-scripts', '--no-plugins', '--no-audit', '--no-interaction', '--no-progress', '--no-ansi'];
    const extra = { COMPOSER_POLICY_COOLDOWN_PERIOD: cooldown && MIN_AGE_HOURS > 0 ? `${MIN_AGE_HOURS} hours` : '0' };
    if (noBlocking) extra.COMPOSER_NO_BLOCKING = '1';
    const r = run('composer', args, m.dir, extra);
    return { ok: r.status === 0, blocked: /affected by security advisories|security advisor/i.test(`${r.stdout}\n${r.stderr}`) };
}

function composerFix(m, names, { cooldown }) {
    if (composerUpdate(m, names, { cooldown }).ok) return;
    // Razem się nie da (któraś paczka nie ma poprawki albo jest w karencji) – każda osobno, żeby jedna
    // nie blokowała reszty. Gdy Composer odrzuca rozwiązanie, bo ZABLOKOWANA (zablokowana przez inną
    // paczkę) wersja ma podatność bez poprawki, druga próba jest bez blokady – wynik i tak sprawdza
    // ponowny audyt (nowa podatność = cofnięcie) i kontrola karencji.
    for (const name of names) {
        const first = composerUpdate(m, [name], { cooldown });
        if (first.ok) continue;
        if (first.blocked && composerUpdate(m, [name], { cooldown, noBlocking: true }).ok) {
            console.log(`Composer (${where(m.dir)}): ${name} – zaktualizowana z pominięciem blokady podatnych wersji innych paczek`);
            continue;
        }
        console.log(`Composer (${where(m.dir)}): ${name} – brak wersji bez podatności w dozwolonym zakresie (albo w karencji)`);
    }
}

// Bez --force: npm nie przekroczy zakresów z package.json (żadnych nowych wersji głównych).
// --before = karencja; kod wyjścia ≠ 0 bywa też, gdy części podatności nie da się tak poprawić.
function npmFix(m, { cooldown }) {
    const args = ['audit', 'fix', '--package-lock-only', '--ignore-scripts', '--no-fund'];
    if (cooldown && MIN_AGE_HOURS > 0) args.push(`--before=${CUTOFF.toISOString()}`);
    run('npm', args, m.dir);
}

function fix(m, targets, opts) {
    if (m.eco === 'composer') composerFix(m, targets, opts);
    else npmFix(m, opts);
}

// ---------------------------------------------------------------- przebieg dla jednego pliku blokady

async function processManifest(m, prs) {
    const before = audit(m);
    const result = { m, before, targets: [], covered: [], invalid: [], changes: [], fixed: [], files: [], why: '', waiting: [], manual: [], young: [] };
    if (!before.length) return result;

    for (const pkg of pkgsOf(before)) {
        const own = before.filter((a) => a.pkg === pkg);
        const by = coveringPrs(m.eco, pkg, own, prs);
        if (by.length) {
            result.covered.push({ pkg, prs: by.map((pr) => ({ number: pr.number, url: pr.url })) });
            console.log(`${m.key}: ${pkg} – już jest PR: ${by.map((pr) => `#${pr.number}`).join(', ')}`);
        } else if (m.eco === 'composer' && !COMPOSER_NAME.test(pkg)) {
            result.invalid.push(pkg);
            console.log(`::warning::${m.key}: pominięta paczka o nietypowej nazwie: ${pkg}`);
        } else {
            result.targets.push(pkg);
            console.log(`${m.key}: ${pkg} – do poprawy (${own.map((a) => a.id).join(', ')})`);
        }
    }
    if (!result.targets.length) return result;

    const saved = snapshot(m);
    const versionsBefore = versionsOf(m, saved[LOCK[m.eco]]);
    fix(m, result.targets, { cooldown: true });
    const changes = diffVersions(m.eco, versionsBefore, versionsOf(m, readFileSync(lockPath(m), 'utf8')));
    const after = audit(m);
    const afterPkgs = new Set(pkgsOf(after));
    const beforeKeys = new Set(before.map(advisoryKey));
    const introduced = after.filter((a) => !beforeKeys.has(advisoryKey(a)));
    const fixedTargets = result.targets.filter((p) => !afterPkgs.has(p));
    result.young = changes.length ? await tooYoung(m, changes) : [];

    let reason = '';
    if (!changes.length) {
        reason = 'nochange';
        result.why = 'aktualizacja nic nie zmieniła';
    } else if (result.young.length) {
        reason = 'young';
        result.why = `menedżer pakietów pominął karencję (${result.young.map((y) => `${y.name} ${y.version}`).join(', ')}) – zmiany cofnięte`;
    } else if (introduced.length) {
        reason = 'introduced';
        result.why = `po aktualizacji pojawiły się nowe podatności (${introduced.map((a) => `${a.pkg} ${a.id}`).join(', ')}) – zmiany cofnięte`;
    } else if (!fixedTargets.length) {
        reason = 'nofix';
        result.why = 'zmiany nie usunęły żadnej z podatności – cofnięte';
    }

    if (result.why) {
        restore(m, saved);
    } else {
        result.changes = changes.map((c) => ({ ...c, vulnerable: before.some((a) => a.pkg === c.name) }));
        result.fixed = before.filter((a) => !afterPkgs.has(a.pkg));
        result.files = changedFiles(m, saved);
    }
    console.log(`${m.key}: ${result.why || `poprawione ${fixedTargets.join(', ')}`}`);

    // Co zostało (z paczek, którymi nikt się nie zajmuje): poprawka w karencji czy potrzebny człowiek?
    // Próba bez karencji na kopii plików – paczka, którą by naprawiła, czeka do kolejnego przebiegu.
    // Po cofnięciu z powodu nowej podatności – zawsze człowiek.
    const left = (result.why ? before : after).filter((a) => result.targets.includes(a.pkg));
    if (left.length) {
        let withoutCooldown = new Set(pkgsOf(left));
        if (MIN_AGE_HOURS > 0 && reason !== 'introduced') {
            const kept = snapshot(m);
            fix(m, pkgsOf(left), { cooldown: false });
            withoutCooldown = new Set(pkgsOf(audit(m)));
            restore(m, kept);
        }
        for (const pkg of pkgsOf(left)) {
            const advisories = left.filter((a) => a.pkg === pkg);
            if (withoutCooldown.has(pkg)) result.manual.push({ pkg, advisories });
            else result.waiting.push({ pkg, advisories });
        }
    }
    return result;
}

// ---------------------------------------------------------------- opisy

function advisoryLinks(advisories) {
    return advisories.slice(0, 5).map((a) => (a.url ? `[${md(a.id)}](${a.url})` : md(a.id))).join(', ') + (advisories.length > 5 ? ` i ${advisories.length - 5} innych` : '');
}

export function manualHint(advisories) {
    return unique(advisories.map((a) => a.fix).filter(Boolean)).join('; ') || 'brak wersji z poprawką w dozwolonym zakresie (composer.json / package.json) – potrzebna nowa wersja główna albo poprawka jeszcze nie wyszła';
}

function makeTitle(fixedTargets, changes) {
    const prefix = 'Bezpieczeństwo (auto): ';
    const names = unique(fixedTargets);
    if (names.length === 1) {
        const change = changes.find((c) => c.name === names[0]);
        if (change) return `${prefix}${change.name} ${change.from.join(', ')} → ${change.to.join(', ')}`;
    }
    const more = names.length > 3 ? ` i ${names.length - 3} inne` : '';
    const title = `${prefix}${packages(names.length)} (${names.slice(0, 3).join(', ')}${more})`;
    return title.length > 120 ? `${title.slice(0, 117)}…` : title;
}

function makeBody({ results, kept, auto, eligible, blockers }) {
    const out = ['## Automatyczna poprawka bezpieczeństwa', ''];
    out.push(
        `Codzienne **łatki bezpieczeństwa** ([przebieg](${RUN_URL})) zaktualizowały ` +
            `${kept.map((r) => code(lockPath(r.m))).join(', ')}. Ponowny audyt potwierdził, że poniższe podatności zniknęły. ` +
            `Karencja nowych wersji: ${MIN_AGE_HOURS} h.`,
        '',
    );

    out.push('### Usunięte podatności', '', '| Paczka | Gdzie | Advisory | Waga | Podatne wersje |', '|---|---|---|---|---|');
    for (const a of kept.flatMap((r) => r.fixed).slice(0, MAX_LIST)) {
        const link = a.url ? `[${md(a.id)}](${a.url})` : md(a.id);
        out.push(`| ${cellCode(a.pkg)} | ${ECO_LABEL[a.eco]}, ${md(where(a.dir))} | ${link} ${md(a.title)} | ${md(a.severity)} | ${cellCode(a.affected)} |`);
    }
    out.push('');

    out.push('### Zmienione wersje', '', '| Paczka | Gdzie | Było | Jest | Zmiana | |', '|---|---|---|---|---|---|');
    for (const r of kept) {
        const sorted = [...r.changes].sort((a, b) => b.vulnerable - a.vulnerable || a.name.localeCompare(b.name));
        for (const c of sorted.slice(0, MAX_LIST)) {
            out.push(`| ${cellCode(c.name)} | ${ECO_LABEL[c.eco]}, ${md(where(r.m.dir))} | ${md(c.from.join(', ')) || '–'} | ${md(c.to.join(', ')) || '–'} | ${KIND_LABEL[c.kind]} | ${c.vulnerable ? 'podatna' : 'zależność'} |`);
        }
        if (sorted.length > MAX_LIST) out.push(`| … | | | | | i ${sorted.length - MAX_LIST} innych |`);
    }
    out.push('');

    const manual = results.flatMap((r) => r.manual.map((x) => ({ ...x, m: r.m })));
    const waiting = results.flatMap((r) => r.waiting.map((x) => ({ ...x, m: r.m })));
    if (manual.length) {
        out.push('### Nadal podatne – do ręcznej poprawki', '');
        for (const x of manual) out.push(`- ${code(x.pkg)} (${ECO_LABEL[x.m.eco]}, ${md(where(x.m.dir))}): ${advisoryLinks(x.advisories)} – ${md(manualHint(x.advisories))}`);
        out.push('');
    }
    if (waiting.length) {
        out.push(`### Czekają na karencję (${MIN_AGE_HOURS} h) – kolejny przebieg je poprawi`, '');
        for (const x of waiting) out.push(`- ${code(x.pkg)} (${ECO_LABEL[x.m.eco]}, ${md(where(x.m.dir))}): ${advisoryLinks(x.advisories)}`);
        out.push('');
    }
    const covered = results.flatMap((r) => r.covered.map((c) => ({ ...c, m: r.m })));
    if (covered.length) {
        out.push('### Pominięte – mają już otwarty PR', '');
        for (const c of covered) out.push(`- ${code(c.pkg)} (${ECO_LABEL[c.m.eco]}, ${md(where(c.m.dir))}): ${c.prs.map((p) => `#${p.number}`).join(', ')}`);
        out.push('');
    }

    out.push('### Testy i scalenie', '');
    out.push('- Testy aplikacji idą w tym samym przebiegu – wynik pojawi się jako status **Testy (Łatki)** przy commicie i komentarz w tym PR-ze. (PR utworzony tokenem `GITHUB_TOKEN` nie uruchamia workflowów `pull_request`.)');
    if (auto) {
        out.push('- Auto-scalenie: **tak** – po zielonych testach PR scali się sam i ruszy wdrożenie.');
    } else {
        out.push(`- Auto-scalenie: **nie** – ${blockers.map(md).join('; ')}.`);
        if (eligible) out.push('  Zmiana spełnia warunki auto-scalenia (same patch/minor, tylko pliki blokad, testy przed scaleniem).');
        out.push('- Po przejrzeniu scal ręcznie. **Scalenie do `main` zwykle oznacza wdrożenie na produkcję.**');
    }
    out.push('');

    const commands = kept.map((r) =>
        r.m.eco === 'composer'
            ? `(${r.m.dir}) composer update ${r.targets.join(' ')} --with-all-dependencies --minimal-changes --no-install --no-scripts --no-plugins`
            : `(${r.m.dir}) npm audit fix --package-lock-only --ignore-scripts${MIN_AGE_HOURS > 0 ? ' --before=<karencja>' : ''}`,
    );
    out.push('<details><summary>Wykonane polecenia</summary>', '', '```', ...commands, '```', '', '</details>', '');

    // Znacznik dla kolejnych przebiegów: te paczki mają już PR (patrz coveringPrs)
    const marker = unique(kept.flatMap((r) => r.fixed.map((a) => `${a.eco}:${a.pkg}`))).join(' ');
    out.push(`<!-- ${MARKER}: ${marker} -->`);
    return `${out.join('\n')}\n`;
}

function makeCommitMessage(title, kept) {
    const lines = [title, '', 'Automatyczna poprawka z codziennych łatek bezpieczeństwa.', '', 'Podatności:'];
    for (const a of kept.flatMap((r) => r.fixed)) lines.push(`- ${a.pkg} (${where(a.dir)}): ${a.id} (${a.severity}) ${a.url}`.trimEnd());
    lines.push('', 'Zmienione wersje:');
    for (const r of kept) {
        for (const c of r.changes) lines.push(`- ${c.name} ${c.from.join(', ') || '–'} → ${c.to.join(', ') || '–'} (${KIND_LABEL[c.kind].replace(/\*/g, '')})`);
    }
    lines.push('', `Przebieg: ${RUN_URL}`);
    return `${lines.join('\n')}\n`;
}

// Lista do zgłoszenia "do ręcznej naprawy" (Markdown) – pusta, gdy nic nie wymaga człowieka
function makeManualList(results) {
    const lines = [];
    for (const r of results) {
        for (const x of r.manual) lines.push(`- ${code(x.pkg)} (${ECO_LABEL[r.m.eco]}, ${md(where(r.m.dir))}): ${advisoryLinks(x.advisories)} – ${md(manualHint(x.advisories))}`);
        for (const pkg of r.invalid) lines.push(`- ${code(pkg)} (${ECO_LABEL[r.m.eco]}, ${md(where(r.m.dir))}): nietypowa nazwa paczki – pominięta przez automat`);
    }
    return lines.slice(0, MAX_LIST).join('\n') + (lines.length > MAX_LIST ? `\n- … i ${lines.length - MAX_LIST} innych (pełna lista w przebiegu)` : '');
}

// Warunki auto-scalenia: same patch/minor, bez dodanych i usuniętych paczek, tylko pliki blokad,
// gałąź main i włączona zmienna aplikacji. Podatności, których nie da się poprawić, nie blokują
// scalenia tych, które się dało (trafiają do zgłoszenia).
export function autoMergeDecision({ changes, otherFiles, base, automerge }) {
    const risky = changes.filter((c) => RANK[c.kind] > RANK.minor);
    const blockers = [];
    if (risky.length) blockers.push(`zmiany wymagające przejrzenia: ${risky.map((c) => `${c.name} (${KIND_LABEL[c.kind].replace(/\*/g, '')})`).join(', ')}`);
    if (otherFiles.length) blockers.push(`zmienione pliki poza blokadami: ${otherFiles.join(', ')}`);
    const eligible = !blockers.length;
    if (base !== MAIN) blockers.push(`przebieg na gałęzi ${base} (test) – bez auto-scalenia`);
    if (automerge !== 'true') blockers.push('auto-scalenie wyłączone w tej aplikacji (zmienna repozytorium LATKI_AUTOSCALANIE ≠ true)');
    return { auto: !blockers.length, eligible, blockers };
}

// ---------------------------------------------------------------- przygotuj

async function prepare(dir) {
    mkdirSync(dir, { recursive: true });
    const manifests = detectManifests();
    console.log(`Pliki blokad: ${manifests.map((m) => lockPath(m)).join(', ') || 'brak'}`);
    const prs = manifests.length ? openPrs() : [];

    const results = [];
    for (const m of manifests) results.push(await processManifest(m, prs));

    const kept = results.filter((r) => r.changes.length);
    const manualList = makeManualList(results);
    const manualCount = results.reduce((n, r) => n + r.manual.length + r.invalid.length, 0);
    const waitingCount = results.reduce((n, r) => n + r.waiting.length, 0);
    setOutput('reczne', String(manualCount));
    setOutput('reczne_md', manualList);
    setOutput('czeka', String(waitingCount));
    writeFileSync(`${dir}/reczne.md`, manualList);

    const allBefore = results.reduce((n, r) => n + r.before.length, 0);
    if (!kept.length) {
        const parts = [];
        if (!allBefore) parts.push('audyty nie wskazały podatnych paczek');
        const covered = results.flatMap((r) => r.covered.map((c) => `${c.pkg} (${c.prs.map((p) => `#${p.number}`).join(', ')})`));
        if (covered.length) parts.push(`mają już otwarte PR-y: ${covered.join(', ')}`);
        if (waitingCount) parts.push(`${packages(waitingCount)} czeka na karencję`);
        if (manualCount) parts.push(`${packages(manualCount)} do ręcznej naprawy`);
        const why = results.filter((r) => r.why).map((r) => `${r.m.key}: ${r.why}`);
        if (why.length) parts.push(why.join('; '));
        const summary = `bez PR-a – ${parts.join('; ') || 'nic do poprawy'}`;
        setOutput('create', 'false');
        setOutput('auto', 'false');
        setOutput('podsumowanie', summary);
        stepSummary(`### Łatki bezpieczeństwa\n\n${summary}${manualList ? `\n\n**Do ręcznej naprawy:**\n\n${manualList}` : ''}`);
        console.log(summary);
        return;
    }

    // Pliki zmienione poza blokadami (np. package.json podbity przez npm) – blokują auto-scalenie
    const locks = new Set(manifests.map((m) => lockPath(m)));
    const otherFiles = kept.flatMap((r) => r.files).filter((f) => !locks.has(f));
    const changes = kept.flatMap((r) => r.changes);
    const decision = autoMergeDecision({ changes, otherFiles, base: BASE, automerge: env.AUTOMERGE });

    const fixedTargets = kept.flatMap((r) => r.targets.filter((p) => r.fixed.some((a) => a.pkg === p)));
    const title = makeTitle(fixedTargets, changes);
    const body = makeBody({ results, kept, ...decision });
    writeFileSync(`${dir}/pr-body.md`, body);
    writeFileSync(`${dir}/commit-msg.txt`, makeCommitMessage(title, kept));
    writeFileSync(`${dir}/pliki.txt`, unique(kept.flatMap((r) => r.files)).map((f) => `${f}\n`).join(''));

    setOutput('create', 'true');
    setOutput('auto', decision.auto ? 'true' : 'false');
    setOutput('title', title);
    setOutput('podsumowanie', `przygotowana: ${title}`);
    stepSummary(body);
    console.log(`Tytuł: ${title}\nAuto-scalenie: ${decision.auto ? 'tak' : `nie – ${decision.blockers.join('; ')}`}`);
}

// ---------------------------------------------------------------- start

const isMain = import.meta.url === pathToFileURL(process.argv[1] ?? '').href;
if (isMain) {
    const [command, dir] = process.argv.slice(2);
    if (command !== 'przygotuj' || !dir) {
        console.error('Użycie: node skrypty/latki.mjs przygotuj <katalog roboczy>');
        process.exit(2);
    }
    prepare(dir).catch((error) => {
        console.error(`::error::${error.message}`);
        process.exit(1);
    });
}
