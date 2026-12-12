# Feed renderer preparation

The renderer belongs to this repository. `site/UPSTREAM.json` records the
compact public source adopted from the exact previous site revision. No feed
corpus, generated HTML, private application code or old cloud runtime is copied.
Run `python3 tools/feed-renderer/verify-site-source.py` to verify its provenance.

Install the exact frontend lock with `npm ci` in `site/` during image/build
preparation. Rendering uses local Hugo, PostCSS and Pagefind executables; it
must never download a dependency during a production render. The eight font
files are included locally. No Dart Sass or Hugo deployment edition is needed.

The offline renderer is a preparation stage. A successful build alone does
not prove canonical storage lineage, importer preservation, runtime capacity,
cloud permissions or production cutover. Production continues to serve the
existing site until those independent gates pass.
