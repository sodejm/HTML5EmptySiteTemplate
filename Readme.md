#HTML Basic Example Site template [![Deploy to Azure](http://azuredeploy.net/deploybutton.png)](https://azuredeploy.net/)

## Software bill of materials

[`cyclonedx-sbom.json`](cyclonedx-sbom.json) is the CycloneDX 1.6 inventory
for this template. It covers the shipped HTML, favicon, and Azure deployment
template, plus the Bootstrap CSS and image URLs declared in the HTML. The
Bootstrap hash comes from the Subresource Integrity attribute for the exact
stylesheet URL. Generation runs offline. CDN availability, remote response
bytes and their dependencies, documentation assets, and software chosen at
deployment time are outside the inventory.

After updating the site, stage any new files, then regenerate and check the
inventory from the repository root:

```sh
python3 tools/generate_sbom.py
git add cyclonedx-sbom.json
python3 tools/generate_sbom.py --check
python3 tests/test_sbom.py
```

If the generator reports unclassified files or unsupported HTML, update it
and its tests to account for the new inputs. Commit the refreshed inventory
with the source changes. The **CycloneDX SBOM freshness** check runs on pull
requests to `master`.
