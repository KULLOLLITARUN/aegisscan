# 3D libraries for the Files code-city view: vetting record

Recorded 2026-12-10 on `ui-fix-first`. This is a record of what was checked and what was not. It is not an
approval: nothing was added to `ui/package.json`, and no scanner or UI code changed. Rule: only add a third-party
package after vetting it, and the dashboard makes no request to another origin (`aegis-human-ui` skill, the server's
Content-Security-Policy allows its own origin only).

## Verdict

- **three + `@react-three/fiber`: acceptable to add**, after your read of this note. Small tree, MIT, no install scripts.
- **`@react-three/drei`: not recommended for this view.** It pulls in a 66-package tree (with fiber and three),
  includes components that fetch from public CDNs by default, and the view needs almost nothing from it.
- **Poly Haven HDRI: not needed.** Flat, matt buildings need no environment map. If one is wanted later it must be a
  local file in the bundle, never loaded from a CDN.
- **Theatre.js: still out**, as agreed.

This differs from the 2026-12-05 plan, which allowed drei and one HDRI. The reasons are below.

## What was checked

Done in an empty scratch folder outside the repository (`npm install --ignore-scripts`, nothing run).
Versions: three 0.187.0, `@react-three/fiber` 9.8.2, `@react-three/drei` 10.7.9, with react and react-dom 19.3.1
(the dashboard's own versions; fiber's peer range is `>=19 <19.4`, so they fit).

| Check | Result |
|---|---|
| Licences | three, fiber, drei: MIT. Whole tree of 66 packages: 56 MIT, 5 Apache-2.0 (including hls.js and the MediaPipe vision package), 3 ISC, 1 BSD-3-Clause, 1 with no licence field (`webgl-constants`, 2022, a drei dependency). |
| Install-time scripts (preinstall, install, postinstall) | None in any of the 66 packages. Four have a `prepare` script (`@tweenjs/tween.js`, `camera-controls`, `cross-spawn`, `hls.js`); `prepare` does not run when a package is installed from the registry as a dependency. |
| Native code (`binding.gyp`) | None. |
| Known advisories | `npm audit --omit=dev`: 0 vulnerabilities. |
| Signatures | `npm audit signatures`: all 66 have verified registry signatures; 9 also have verified provenance attestations. I did not record which 9. |
| Deprecated packages | None flagged in the lockfile. |
| Size of the tree | 66 packages, 171 MB on disk (most of it from drei's dependencies; I did not measure each package). three alone has no dependencies. fiber adds 10 (`buffer`, `base64-js`, `zustand`, `its-fine`, `scheduler`, `suspend-react`, `react-use-measure`, `use-sync-external-store`, `@babel/runtime`, `@types/webxr`). |
| Bundle size, measured | A tiny scene with fiber and orbit controls builds to about 1.16 MB (315 KB gzip) either way, with drei's `OrbitControls` or three's own `OrbitControls`. three dominates; drei adds almost nothing once unused parts are dropped. The dashboard's bundle today is 365 KB (117 KB gzip). A lazy-loaded chunk of this size would load only when the code-city view is opened. |
| Release dates of the installed versions | Newest: `@monogrid/gainmap-js` 3.7.5 (2026-12-09), `hls.js` 1.7.5 (2026-12-08), `fflate` 0.8.4 (2026-12-07), `@babel/runtime` 7.29.17 (2026-12-02). All three of the first are drei dependencies (`fflate` is already a dependency of the dashboard). Very recent releases are not evidence of a problem, but they are the window in which a compromised release would still be live. three (2026-10-30) and fiber 9.8.2 are older than the 8 newest listed. |

### Network requests built into the libraries (searched in the installed code)

The dashboard must not call another origin, and its Content-Security-Policy would block these anyway. They are
off the table unless the feature is switched off or replaced with local files:

| Package | Remote address in the code | When it is used |
|---|---|---|
| drei | `cdn.jsdelivr.net/gh/pmndrs/drei-assets`, `raw.githack.com/...drei-assets/.../hdri/`, `rawcdn.githack.com/...` (clouds, normal maps), matcaps from `rawcdn.githack.com/emmelleppi/matcaps` | `Environment` with a preset, `Cloud`, `Matcap` textures: the default sources |
| drei | `www.gstatic.com/draco/versioned/decoders/...` | `useGLTF` with Draco, by default |
| drei | `storage.googleapis.com/mediapipe-models/...` | the face-tracking component |
| `detect-gpu` (drei) | `unpkg.com/detect-gpu` benchmark data | GPU detection |
| `troika-three-text` (drei `Text`) | `cdn.jsdelivr.net/gh/lojjic/unicode-font-resolver`, `fonts.googleapis.com` | `Text` with no local font |
| fiber | none that are fetched (only documentation links in comments) | |
| three | none that are fetched | |

None of these are used by a scene made of boxes, lines and a local orbit control. With drei the risk is that one of
them is pulled in by default without anyone noticing, and the browser then reports a blocked request.

## Not checked

- I did not read three's or fiber's source. The checks above are of metadata, install scripts, licences, advisories,
  signatures, remote addresses and a test build.
- The 9 attested packages were not identified, and the build provenance was not compared with the source repositories.
- Run-time behaviour in a real browser (WebGL context loss, memory on large file sets) was not tried.
- Not legal advice on licences; all are permissive.
- No Poly Haven file was fetched or inspected, because the recommendation is not to use one.

## What I'd do if you agree

1. Add only `three` and `@react-three/fiber`, pinned to exact versions in `ui/package.json` and the lockfile, with
   install scripts off in the project's npm config (`ignore-scripts=true`). Use three's own `OrbitControls`
   (`three/examples/jsm/controls/OrbitControls.js`), and no drei.
2. Lazy-load the view so the dashboard's first load stays at today's size.
3. Add a test that fails if the built dashboard contains a remote address (the screenshot run already prints requests
   to other origins, which must stay empty).
4. Re-run this check on whatever versions are in the lockfile when the dependency is added, and look at the
   publish dates again, because the newest versions above are only days old.

## Decision for the owner

- **A (recommended):** three + fiber, no drei, no HDRI, as above.
- **B:** the approved plan as written (three + fiber + drei + one HDRI). It works, but needs the CDN defaults avoided
  by hand in every drei component used, and brings 50 more packages, some released this week, to avoid nothing we need.
