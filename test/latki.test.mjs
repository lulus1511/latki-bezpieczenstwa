// Testy części obliczeniowej: node --test test/
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import {
    autoMergeDecision,
    classify,
    composerVersions,
    coveringPrs,
    diffVersions,
    manifestsFrom,
    manualHint,
    markerPackages,
    md,
    npmVersions,
    packages,
    parseComposerAudit,
    parseNpmAudit,
} from '../skrypty/latki.mjs';

describe('manifestsFrom', () => {
    it('wykrywa pliki blokad w katalogu głównym i podkatalogach, pomija vendor i node_modules', () => {
        const found = manifestsFrom([
            'composer.lock',
            'frontend/package-lock.json',
            'backend/composer.lock',
            'backend/vendor/x/composer.lock',
            'node_modules/a/package-lock.json',
            'docs/package.json',
        ]);
        assert.deepEqual(
            found.map((m) => m.key),
            ['composer:.', 'composer:backend', 'npm:frontend'],
        );
    });

    it('lista z LATKI_KATALOGI zastępuje wykrywanie', () => {
        assert.deepEqual(
            manifestsFrom(['composer.lock'], 'npm:frontend composer:backend/').map((m) => m.key),
            ['composer:backend', 'npm:frontend'],
        );
    });

    it('odrzuca nieznany ekosystem i ścieżki poza repozytorium', () => {
        assert.throws(() => manifestsFrom([], 'pip:.'), /nieznany ekosystem/);
        assert.deepEqual(manifestsFrom([], 'npm:../inne'), []);
    });
});

describe('parseComposerAudit', () => {
    it('czyta advisory także z listy w postaci obiektu i zapamiętuje katalog', () => {
        const out = parseComposerAudit(
            {
                advisories: {
                    'openspout/openspout': {
                        1: {
                            advisoryId: 'PKSA-fzw3-cjhk-3239',
                            packageName: 'openspout/openspout',
                            affectedVersions: '>=3.4.0,<=5.16.0',
                            title: 'DoS',
                            cve: null,
                            link: 'https://github.com/openspout/openspout/security/advisories/GHSA-84qc-g7hh-cwgg',
                            severity: 'high',
                        },
                    },
                },
            },
            'backend',
        );
        assert.equal(out.length, 1);
        assert.equal(out[0].pkg, 'openspout/openspout');
        assert.equal(out[0].dir, 'backend');
        assert.equal(out[0].id, 'GHSA-84qc-g7hh-cwgg');
        assert.deepEqual(out[0].ids.sort(), ['GHSA-84QC-G7HH-CWGG', 'PKSA-FZW3-CJHK-3239']);
    });

    it('pusta lista to brak podatności, brak klucza to błąd', () => {
        assert.deepEqual(parseComposerAudit({ advisories: [] }), []);
        assert.throws(() => parseComposerAudit({}), /brak klucza "advisories"/);
    });
});

describe('parseNpmAudit', () => {
    const report = {
        vulnerabilities: {
            vite: {
                name: 'vite',
                via: [{ source: 1, name: 'vite', title: 'RCE', url: 'https://github.com/advisories/GHSA-aaaa-bbbb-cccc', severity: 'critical', range: '<8.3.7' }],
                fixAvailable: true,
            },
            ws: { name: 'ws', via: [{ source: 2, name: 'ws', title: 'DoS', url: 'https://github.com/advisories/GHSA-dddd-eeee-ffff', severity: 'high', range: '<8.23.0' }], fixAvailable: false },
            parent: { name: 'parent', via: ['ws'], fixAvailable: { name: 'parent', version: '3.0.0', isSemVerMajor: true } },
        },
    };

    it('bierze advisory tylko z obiektów w "via" i opisuje brak poprawki', () => {
        const out = parseNpmAudit(report, 'frontend');
        assert.deepEqual(out.map((a) => a.pkg).sort(), ['vite', 'ws']);
        assert.equal(out.find((a) => a.pkg === 'ws').fix, 'brak wydanej poprawki');
        assert.equal(out.find((a) => a.pkg === 'vite').id, 'GHSA-aaaa-bbbb-cccc');
        assert.equal(out[0].dir, 'frontend');
    });

    it('błąd npm audit przerywa', () => {
        assert.throws(() => parseNpmAudit({ error: { summary: 'brak sieci' } }), /brak sieci/);
    });
});

describe('classify', () => {
    it('rozpoznaje patch, minor, major i wersje 0.x', () => {
        assert.equal(classify(['v13.38.0'], ['v13.38.2']), 'patch');
        assert.equal(classify(['v13.38.0'], ['v13.49.0']), 'minor');
        assert.equal(classify(['v4.33.0'], ['v5.16.2']), 'major');
        assert.equal(classify(['0.21.1'], ['0.22.0']), 'major');
        assert.equal(classify(['0.21.1'], ['0.21.4']), 'patch');
        assert.equal(classify([], ['1.0.0']), 'added');
        assert.equal(classify(['1.0.0'], []), 'removed');
        assert.equal(classify(['dev-main'], ['1.0.0']), 'unknown');
    });

    it('npm: kilka kopii paczki – liczy się najgorsza zmiana', () => {
        assert.equal(classify(['7.5.0', '8.1.0'], ['7.5.1', '8.2.0']), 'minor');
        assert.equal(classify(['7.5.0'], ['7.5.1', '8.0.0']), 'major');
    });
});

describe('composerVersions / npmVersions / diffVersions', () => {
    it('porównuje wersje z plików blokad i przenosi daty publikacji', () => {
        const before = composerVersions({ packages: [{ name: 'a/b', version: '1.0.0', time: '2026-01-01T00:00:00+00:00' }], 'packages-dev': [] });
        const after = composerVersions({ packages: [{ name: 'a/b', version: '1.0.1', time: '2026-12-20T00:00:00+00:00' }, { name: 'c/d', version: '2.0.0' }] });
        const changes = diffVersions('composer', before, after);
        assert.deepEqual(changes.map((c) => [c.name, c.kind]), [['a/b', 'patch'], ['c/d', 'added']]);
        assert.equal(changes[0].times['1.0.1'], '2026-12-20T00:00:00+00:00');
    });

    it('npm: zbiera kopie paczki z zagnieżdżonych node_modules, pomija dowiązania', () => {
        const map = npmVersions({
            packages: {
                '': { name: 'app' },
                'node_modules/ws': { version: '8.22.0' },
                'node_modules/x/node_modules/ws': { version: '7.5.10' },
                'node_modules/local': { link: true, resolved: '../local' },
            },
        });
        assert.deepEqual(map.get('ws').versions.sort(), ['7.5.10', '8.22.0']);
        assert.equal(map.has('local'), false);
    });
});

describe('coveringPrs', () => {
    const prs = [
        { number: 1, title: 'Bump guzzlehttp/guzzle from 8.7.0 to 8.8.1', headRefName: 'dependabot/composer/guzzlehttp/guzzle-8.8.1', labels: [] },
        { number: 2, title: 'Bezpieczeństwo (auto): 2 paczki', headRefName: 'security/auto-2026-12-23', labels: [{ name: 'security-autofix' }], body: '<!-- security-autofix-packages: npm:vite npm:ws -->' },
        { number: 3, title: 'Bump lodash.merge', headRefName: 'dependabot/npm_and_yarn/lodash.merge-4.6.3', labels: [] },
        { number: 4, title: 'Fix GHSA-aaaa-bbbb-cccc', headRefName: 'fix/cos', labels: [] },
        { number: 5, title: 'Bump laravel/framework', headRefName: 'x', labels: [], isCrossRepository: true },
    ];

    it('PR Dependabota po nazwie paczki, nasz PR po znaczniku', () => {
        assert.deepEqual(coveringPrs('composer', 'guzzlehttp/guzzle', [], prs).map((p) => p.number), [1]);
        assert.deepEqual(coveringPrs('npm', 'vite', [], prs).map((p) => p.number), [2]);
        assert.deepEqual(coveringPrs('composer', 'vite', [], prs).map((p) => p.number), []);
    });

    it('nie myli lodash z lodash.merge i nie ufa PR-om z forków', () => {
        assert.deepEqual(coveringPrs('npm', 'lodash', [], prs), []);
        assert.deepEqual(coveringPrs('composer', 'laravel/framework', [], prs), []);
    });

    it('PR wymieniający wszystkie advisory paczki w tytule też się liczy', () => {
        const advisories = [{ ids: ['GHSA-AAAA-BBBB-CCCC'] }];
        assert.deepEqual(coveringPrs('npm', 'inna', advisories, prs).map((p) => p.number), [4]);
    });

    it('znacznik w opisie PR-a', () => {
        assert.deepEqual([...markerPackages('x <!-- security-autofix-packages: composer:a/b npm:c -->')], ['composer:a/b', 'npm:c']);
        assert.equal(markerPackages('bez znacznika').size, 0);
    });
});

describe('autoMergeDecision', () => {
    const patch = { name: 'a/b', kind: 'patch' };

    it('scala same patch/minor w lockach na main przy włączonej zmiennej', () => {
        assert.equal(autoMergeDecision({ changes: [patch, { name: 'c', kind: 'minor' }], otherFiles: [], base: 'main', automerge: 'true' }).auto, true);
    });

    it('blokuje wersję główną, nową paczkę, inne pliki, gałąź testową i wyłączoną zmienną', () => {
        const blocked = (args) => autoMergeDecision({ changes: [patch], otherFiles: [], base: 'main', automerge: 'true', ...args });
        assert.equal(blocked({ changes: [{ name: 'x', kind: 'major' }] }).auto, false);
        assert.equal(blocked({ changes: [{ name: 'x', kind: 'added' }] }).auto, false);
        assert.equal(blocked({ otherFiles: ['frontend/package.json'] }).auto, false);
        assert.equal(blocked({ base: 'test' }).auto, false);
        assert.equal(blocked({ automerge: 'false' }).auto, false);
        // spełnia warunki, tylko auto-scalenie wyłączone
        assert.equal(blocked({ automerge: 'false' }).eligible, true);
        assert.equal(blocked({ changes: [{ name: 'x', kind: 'major' }] }).eligible, false);
    });
});

describe('teksty', () => {
    it('md nie łamie tabel, HTML ani wzmianek', () => {
        assert.equal(md('a | b <script> @user\n x'), 'a \\| b &lt;script> @\u200buser x');
    });

    it('odmiana „paczka”', () => {
        assert.deepEqual([1, 2, 5, 12, 22, 25].map(packages), ['1 paczka', '2 paczki', '5 paczek', '12 paczek', '22 paczki', '25 paczek']);
    });

    it('podpowiedź dla człowieka: z audytu npm albo ogólna', () => {
        assert.equal(manualHint([{ fix: 'brak wydanej poprawki' }]), 'brak wydanej poprawki');
        assert.match(manualHint([{ fix: '' }]), /nowa wersja główna/);
    });
});
