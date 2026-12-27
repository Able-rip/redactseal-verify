# Reproduce the local prerelease evidence
Node v24.24.0; esbuild 0.27.7; exact dependency versions and source hashes in SOURCE-PINS.json.
The existing website's 3 vendored modules are byte-identical to commit eb052321e4d362fea51bb7b0f42a2ebfedcec78f.
The new bounded reachability module is separately authored and tested; not an upstream source claim.
With locally installed dependencies from SOURCE-PINS.json (the package itself has no runtime dependencies), build:
```sh
./node_modules/.bin/esbuild src/worker.ts --bundle --platform=node --format=cjs --target=node22 --minify --legal-comments=linked --metafile=worker-meta.json --outfile=lib/worker.cjs
npm test
python test/matrix.py
npm --cache /tmp/rs-m5-npm-cache pack --offline --ignore-scripts --json
```
The recorded build was repeated, output byte-identical SHA256 c4a8196e2bbc1927d0fced91255664a611a0345332d92d2e0add074cdb4d4af1. This is same-toolchain reproducibility, not independent clean-install proof. Node package local install and audit verified offline; never published. Synthetic fixtures only; no production or user data. No CLI claims complete leak detection; xref unsupported => unknown unless positive category found.
