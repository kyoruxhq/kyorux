# Declarative configuration compatibility coverage

Reference source SHA <code>add22e447</code>.

Oracle image <code>ghcr.io/kyoruxhq/kyorux-gateway:1.0.2</code> with image ID <code>sha256:6eade52ce67befb5fa0a72783791fa39b9959237ca3c041823b663dd0fee725a</code>.

<!-- coverage-summary-start -->
Scanned **184 configs**. Oracle accepted **125**, and **4** were unverified.

Native coverage of oracle-valid configs is **125/125 (100.0%)**.
Rust accepted **125/184 (67.9%)** with native validation.

| Outcome | Configs | Share of scanned |
| --- | ---: | ---: |
| OK native | 125 | 67.9% |
| Needs sidecar | 3 | 1.6% |
| Rejected | 1 | 0.5% |
| Invalid for Kong | 55 | 29.9% |
<!-- coverage-summary-end -->

## Ranked blockers

Counts are per source config, once per blocker. Ranking uses oracle-valid counts first, then unverified counts. Oracle-invalid documents are excluded. Rust revision validation runs after a successful declarative parse, so parse errors can hide additional plugin or router errors.

| Type | Blocker | Oracle valid | Oracle unverified |
| --- | --- | ---: | ---: |
| Plugin | <code>foo</code> | 0 | 2 |
| Field | <code>oauth2_credentials[].consumer</code> | 0 | 1 |
| Field | <code>oauth2_credentials[].redirect_uris[]</code> | 0 | 1 |
| Plugin | <code>go-hello</code> | 0 | 1 |

## Inputs and validation

- Kyorux contributed 7.
- Other reference sources contributed 10.
- Spec fixtures contributed 1.
- Specs contributed 166.
- The source scan includes standalone YAML and JSON with a root `_format_version`, Lua string literals containing those documents, and Markdown examples in fences or shell heredocs. Each occurrence counts separately. All YAML and JSON files in an explicitly supplied extra directory count as candidates.
- Rust uses the Kyorux defaults profile and the same config parser and revision builders as `kyorux config check`. The two direct `mocksocket` references in the start/stop spec are checked with the installed compatibility fixture, which supplies the reference test's successful and missing secrets without its external HTTP server. Sidecar classification requires a successful delegation-enabled build and lists the plugins that prevented the native build. No Rust gateway or sidecar is started. Revision diagnostics use the engine's normalized indices.
- Both engines use the inferred router flavor. The oracle uses the local image's DB-less declarative parser with bundled schemas, in one offline container per flavor. Route `expression` or `priority` selects `expressions`, and `path_handling: v1` selects `traditional`. Other configs use `traditional_compatible`. An oracle schema rejection takes precedence in the outcome column. Missing plugin schemas, parser exceptions and Docker failures remain unverified. The check measures DB-less schema and Rust build acceptance. Gateway startup, PostgreSQL, hybrid synchronization, and request behavior are outside the measurement.
- Lua tables, generated configs and runtime template expansion are outside static extraction. Excluded 14 embedded templates that need runtime values.

## Reproduce

```sh
cargo run --locked -p kyorux-config-coverage -- --kong-src ~/code/kyorux-ref-main
```

Use `--reference-sha` with a source snapshot that has no Git metadata. Use `--extra-dir` to include additional configs and `--output` to select a separate report. Keep reports from private configs private because Rust diagnostics can include source values. `--summary-only` prints the totals to stdout, and `--no-oracle` runs without Docker.

## Per-config results

| Source | Result | Oracle | Router flavor | Sidecar plugins / exact Rust diagnostics |
| --- | --- | --- | --- | --- |
| <code>README.md:78</code> | OK native | Valid | traditional_compatible |  |
| <code>docs/guides/oidc-auth0.md:50</code> | Invalid for Kong | Invalid | traditional_compatible | <code>plugins[0].route: reference does not match a declared entity</code><br><code>plugins[1].route: reference does not match a declared entity</code><br><code>plugins[1].name: duplicate plugin in this scope</code> |
| <code>docs/guides/oidc-cognito.md:51</code> | Invalid for Kong | Invalid | traditional_compatible | <code>plugins[0].route: reference does not match a declared entity</code><br><code>plugins[1].route: reference does not match a declared entity</code><br><code>plugins[1].name: duplicate plugin in this scope</code> |
| <code>docs/guides/oidc-entra.md:59</code> | Invalid for Kong | Invalid | traditional_compatible | <code>plugins[0].route: reference does not match a declared entity</code><br><code>plugins[1].route: reference does not match a declared entity</code><br><code>plugins[1].name: duplicate plugin in this scope</code> |
| <code>docs/guides/oidc-keycloak.md:50</code> | Invalid for Kong | Invalid | traditional_compatible | <code>plugins[0].route: reference does not match a declared entity</code><br><code>plugins[1].route: reference does not match a declared entity</code><br><code>plugins[1].name: duplicate plugin in this scope</code> |
| <code>docs/guides/oidc-okta.md:47</code> | Invalid for Kong | Invalid | traditional_compatible | <code>plugins[0].route: reference does not match a declared entity</code><br><code>plugins[1].route: reference does not match a declared entity</code><br><code>plugins[1].name: duplicate plugin in this scope</code> |
| <code>docs/guides/oidc.md:176</code> | OK native | Valid | traditional_compatible |  |
| <code>docs/guides/oidc.md:31</code> | OK native | Valid | traditional_compatible |  |
| <code>docs/guides/oidc.md:642</code> | OK native | Valid | traditional_compatible |  |
| <code>kong/templates/kong_yml.lua:10</code> | OK native | Valid | traditional_compatible |  |
| <code>kyorux/examples/oidc/gateway.yml</code> | OK native | Valid | traditional_compatible |  |
| <code>kyorux/perf/kong.yml</code> | OK native | Valid | traditional_compatible |  |
| <code>kyorux/perf/vs/kong.yml</code> | OK native | Valid | traditional_compatible |  |
| <code>kyorux/test/deck-kong.yml</code> | OK native | Valid | traditional_compatible |  |
| <code>kyorux/test/deck-ro-write.yml</code> | Invalid for Kong | Invalid | traditional_compatible | <code>_info: unknown or unsupported field</code> |
| <code>kyorux/test/go-plugin-kong.yml</code> | Needs sidecar | Plugin schema unavailable | traditional_compatible | <code>go-hello</code><br><code>plugins[0] (go-hello): plugin not supported by the Rust engine yet</code> |
| <code>kyorux/test/kong.yml</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:106</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:112</code> | Invalid for Kong | Invalid | traditional_compatible | <code>_ignore: expected an array</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:123</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:137</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:144</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:164</code> | Invalid for Kong | Invalid | traditional_compatible | <code>services[0].host: required field</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:180</code> | Invalid for Kong | Invalid | traditional_compatible | <code>services[0].protocol: unknown or unsupported protocol</code><br><code>services[0].host: expected a non-empty string</code><br><code>services[0].port: expected an integer between 0 and 65535</code><br><code>services[0].path: expected an RFC 3986 path without empty segments</code><br><code>services[0].retries: expected an integer between 0 and 32767</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:205</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:219</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:226</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:244</code> | Invalid for Kong | Invalid | traditional_compatible | <code>plugins[0].route: reference does not match a declared entity</code><br><code>plugins[1].service: reference does not match a declared entity</code><br><code>plugins[1].consumer: reference does not match a declared entity</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:263</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:273</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:304</code> | Invalid for Kong | Invalid | traditional_compatible | <code>services[0].plugins[0].name: required field</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:327</code> | Needs sidecar | Plugin schema unavailable | traditional_compatible | <code>foo</code><br><code>plugins[0] (foo): plugin not supported by the Rust engine yet</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:34</code> | Invalid for Kong | Invalid | traditional_compatible | <code>_format_version: expected a string</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:350</code> | Invalid for Kong | Invalid | traditional_compatible | <code>services[0].plugins[0].consumer: reference does not match a declared entity</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:376</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:386</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:412</code> | Invalid for Kong | Invalid | traditional_compatible | <code>services[0].routes[0]: HTTP routes must set at least one route matching field</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:42</code> | Invalid for Kong | Invalid | traditional_compatible | <code>_format_version: expected one of: 1.1, 2.1, 3.0</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:437</code> | Invalid for Kong | Invalid | traditional_compatible | <code>services[0].routes[0].paths[0]: should start with: / (fixed path) or ~/ (regex path)</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:466</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:479</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:50</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:511</code> | Invalid for Kong | Invalid | traditional_compatible | <code>services[0].routes[0].plugins[0].name: required field</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:54</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:541</code> | Needs sidecar | Plugin schema unavailable | traditional_compatible | <code>foo</code><br><code>plugins[0] (foo): plugin not supported by the Rust engine yet</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:571</code> | Invalid for Kong | Invalid | traditional_compatible | <code>services[0].routes[0].plugins[0].route: reference does not match a declared entity</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:606</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:620</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:63</code> | Invalid for Kong | Invalid | traditional_compatible | <code>_comment: expected a non-empty string</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:638</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:645</code> | Invalid for Kong | Invalid | traditional_compatible | <code>oauth2_credentials[0].consumer: reference does not match a declared entity</code><br><code>oauth2_credentials[0].consumer: a consumer reference is required</code><br><code>oauth2_credentials[1].consumer: reference does not match a declared entity</code><br><code>oauth2_credentials[1].consumer: a consumer reference is required</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:662</code> | Invalid for Kong | Invalid | traditional_compatible | <code>oauth2_credentials[0].consumer: reference does not match a declared entity</code><br><code>oauth2_credentials[0].consumer: a consumer reference is required</code><br><code>oauth2_credentials[0].name: required field</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:678</code> | Rejected | Parser error | traditional_compatible | <code>oauth2_credentials[0].consumer: a consumer reference is required</code><br><code>oauth2_credentials[0].redirect_uris[1]: cannot parse 'foobar'</code><br><code>oauth2_credentials[1].consumer: expected a reference by name or UUID</code><br><code>oauth2_credentials[1].consumer: a consumer reference is required</code><br><code>oauth2_credentials[1].redirect_uris[0]: cannot parse 'foobar'</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:714</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:72</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:723</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:740</code> | Invalid for Kong | Invalid | traditional_compatible | <code>consumers[0].oauth2_credentials[0].redirect_uris[1]: cannot parse 'foobar'</code><br><code>consumers[0].oauth2_credentials[1].redirect_uris[0]: cannot parse 'foobar'</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:77</code> | Invalid for Kong | Invalid | traditional_compatible | <code>_comment: expected a non-empty string</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:776</code> | Invalid for Kong | Invalid | traditional_compatible | <code>consumers[0].oauth2_credentials[0].consumer: reference does not match a declared entity</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:804</code> | Invalid for Kong | Invalid | traditional_compatible | <code>oauth2_credentials[0].consumer: reference does not match a declared entity</code><br><code>oauth2_credentials[0].consumer: a consumer reference is required</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:816</code> | Invalid for Kong | Invalid | traditional_compatible | <code>oauth2_credentials[0].consumer: reference does not match a declared entity</code><br><code>oauth2_credentials[0].consumer: a consumer reference is required</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:833</code> | Invalid for Kong | Invalid | traditional_compatible | <code>oauth2_credentials[0].consumer: a consumer reference is required</code><br><code>oauth2_credentials[0].oauth2_tokens[0].expires_in: required field missing</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:858</code> | Invalid for Kong | Invalid | traditional_compatible | <code>oauth2_credentials[0].consumer: reference does not match a declared entity</code><br><code>oauth2_credentials[0].consumer: a consumer reference is required</code><br><code>oauth2_credentials[0].oauth2_tokens[0].service: reference does not match a declared entity</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:87</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/01-validate_spec.lua:97</code> | Invalid for Kong | Invalid | traditional_compatible | <code>_ignore: expected an array</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/02-process_auto_fields_spec.lua:117</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/02-process_auto_fields_spec.lua:130</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/02-process_auto_fields_spec.lua:192</code> | Invalid for Kong | Invalid | traditional_compatible | <code>plugins[0].route: reference does not match a declared entity</code><br><code>plugins[1].service: reference does not match a declared entity</code><br><code>plugins[1].consumer: reference does not match a declared entity</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/02-process_auto_fields_spec.lua:20</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/02-process_auto_fields_spec.lua:253</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/02-process_auto_fields_spec.lua:282</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/02-process_auto_fields_spec.lua:33</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/02-process_auto_fields_spec.lua:406</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/02-process_auto_fields_spec.lua:435</code> | OK native | Valid | traditional |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/02-process_auto_fields_spec.lua:545</code> | OK native | Valid | traditional |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/02-process_auto_fields_spec.lua:593</code> | OK native | Valid | traditional |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/02-process_auto_fields_spec.lua:747</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/02-process_auto_fields_spec.lua:760</code> | Invalid for Kong | Invalid | traditional_compatible | <code>oauth2_credentials[0].consumer: a consumer reference is required</code><br><code>oauth2_credentials[1].consumer: reference does not match a declared entity</code><br><code>oauth2_credentials[1].consumer: a consumer reference is required</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/02-process_auto_fields_spec.lua:797</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/02-process_auto_fields_spec.lua:817</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/02-process_auto_fields_spec.lua:858</code> | Invalid for Kong | Invalid | traditional_compatible | <code>oauth2_credentials[0].consumer: a consumer reference is required</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/02-process_auto_fields_spec.lua:86</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/02-process_auto_fields_spec.lua:883</code> | Invalid for Kong | Invalid | traditional_compatible | <code>oauth2_credentials[0].consumer: a consumer reference is required</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:105</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:1064</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:1293</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:1336</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:1343</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:1351</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:1373</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:1409</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:1447</code> | Invalid for Kong | Invalid | traditional_compatible | <code>consumers[0].basicauth_credentials[0].consumer: reference does not match a declared entity</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:1477</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:1514</code> | Invalid for Kong | Invalid | traditional_compatible | <code>consumers[0].basicauth_credentials[0].consumer: reference does not match a declared entity</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:1542</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:1581</code> | Invalid for Kong | Invalid | traditional_compatible | <code>basicauth_credentials[0].consumer: reference does not match a declared entity</code><br><code>basicauth_credentials[0].consumer: a consumer reference is required</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:1609</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:1647</code> | Invalid for Kong | Invalid | traditional_compatible | <code>basicauth_credentials[0].consumer: reference does not match a declared entity</code><br><code>basicauth_credentials[0].consumer: a consumer reference is required</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:1676</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:1685</code> | Invalid for Kong | Invalid | traditional_compatible | <code>oauth2_credentials[0].consumer: reference does not match a declared entity</code><br><code>oauth2_credentials[0].consumer: a consumer reference is required</code><br><code>oauth2_credentials[1].consumer: reference does not match a declared entity</code><br><code>oauth2_credentials[1].consumer: a consumer reference is required</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:1712</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:172</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:1810</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:1973</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:1994</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:2049</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:2081</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:212</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:2152</code> | Invalid for Kong | Invalid | traditional_compatible | <code>plugins[0].route: reference does not match a declared entity</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:2224</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:2246</code> | Invalid for Kong | Invalid | traditional_compatible | <code>services[0].routes[0].service.id: reference does not match a declared entity</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:2267</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:249</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:258</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:338</code> | Invalid for Kong | Invalid | traditional_compatible | <code>plugins[0].service: reference does not match a declared entity</code><br><code>plugins[0].consumer: reference does not match a declared entity</code> |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:359</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:514</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:549</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:726</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:761</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:823</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:96</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:997</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/01-schema/11-declarative_config/04-on-the-fly-migration_spec.lua:162</code> | Invalid for Kong | Invalid | traditional_compatible | <code>services[1].routes[0].snis: route-level SNI matching is unsupported</code><br><code>services[1].routes[0].paths[0]: invalid regex: '/regex.+(' (missing closing parenthesis)</code> |
| <code>spec/01-unit/01-db/10-declarative_spec.lua:16</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/10-declarative_spec.lua:32</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/01-unit/01-db/11-declarative_lmdb_spec.lua:332</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/02-cmd/02-start_stop_spec.lua:399</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/02-cmd/02-start_stop_spec.lua:467</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/02-cmd/02-start_stop_spec.lua:645</code> | Invalid for Kong | Invalid | traditional_compatible | <code>services[0].name: ASCII characters must be alphanumeric, '.', '-', '_' or '~'</code><br><code>services[0].protocol: unknown or unsupported protocol</code><br><code>services[1].routes[0].hosts[1]: expected a valid host with at most one edge wildcard label</code> |
| <code>spec/02-integration/02-cmd/02-start_stop_spec.lua:679</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/02-cmd/02-start_stop_spec.lua:766</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/02-cmd/02-start_stop_spec.lua:852</code> | Invalid for Kong | Invalid | traditional_compatible | <code>vaults[0].name: unsupported vault backend 'mocksocket'</code> |
| <code>spec/02-integration/02-cmd/02-start_stop_spec.lua:942</code> | Invalid for Kong | Invalid | traditional_compatible | <code>vaults[0].name: unsupported vault backend 'mocksocket'</code> |
| <code>spec/02-integration/02-cmd/03-reload_spec.lua:188</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/02-cmd/03-reload_spec.lua:239</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/02-cmd/03-reload_spec.lua:339</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/02-cmd/03-reload_spec.lua:436</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/02-cmd/03-reload_spec.lua:492</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/02-cmd/03-reload_spec.lua:571</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/02-cmd/03-reload_spec.lua:643</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/02-cmd/11-config_spec.lua:175</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/02-cmd/11-config_spec.lua:218</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/02-cmd/11-config_spec.lua:337</code> | Invalid for Kong | Invalid | traditional_compatible | <code>services[0].host: expected a non-empty string</code><br><code>services[0].port: expected an integer between 0 and 65535</code><br><code>services[0].routes: expected an array</code> |
| <code>spec/02-integration/02-cmd/11-config_spec.lua:366</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/02-cmd/11-config_spec.lua:470</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/02-cmd/11-config_spec.lua:55</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/02-cmd/11-config_spec.lua:661</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/02-cmd/11-config_spec.lua:698</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/02-cmd/14-vault_spec.lua:118</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/02-cmd/17-drain_spec.lua:343</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/04-admin_api/02-kong_routes_spec.lua:231</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/04-admin_api/11-reports_spec.lua:7</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/04-admin_api/15-off_spec.lua:1014</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/04-admin_api/15-off_spec.lua:1072</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/04-admin_api/15-off_spec.lua:245</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/04-admin_api/15-off_spec.lua:264</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/04-admin_api/15-off_spec.lua:287</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/04-admin_api/15-off_spec.lua:307</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/04-admin_api/15-off_spec.lua:3104</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/04-admin_api/15-off_spec.lua:3221</code> | Invalid for Kong | Invalid | traditional_compatible | <code>unique_foreigns: unknown or unsupported field</code> |
| <code>spec/02-integration/04-admin_api/15-off_spec.lua:3393</code> | Invalid for Kong | Invalid | traditional_compatible | <code>ck_vs_ek_testcase: unknown or unsupported field</code> |
| <code>spec/02-integration/04-admin_api/15-off_spec.lua:3461</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/04-admin_api/15-off_spec.lua:3491</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/04-admin_api/15-off_spec.lua:392</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/04-admin_api/15-off_spec.lua:413</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/04-admin_api/15-off_spec.lua:535</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/04-admin_api/15-off_spec.lua:582</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/04-admin_api/15-off_spec.lua:602</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/04-admin_api/15-off_spec.lua:647</code> | Invalid for Kong | Invalid | traditional_compatible | <code>services[0].host: required field</code><br><code>services[0].port: expected an integer between 0 and 65535</code> |
| <code>spec/02-integration/04-admin_api/15-off_spec.lua:682</code> | Invalid for Kong | Invalid | traditional_compatible | <code>services[1].id: duplicate ID</code> |
| <code>spec/02-integration/04-admin_api/15-off_spec.lua:739</code> | Invalid for Kong | Invalid | traditional_compatible | <code>services[1].id: duplicate ID</code><br><code>services[1].name: duplicate name</code> |
| <code>spec/02-integration/04-admin_api/15-off_spec.lua:794</code> | Invalid for Kong | Invalid | traditional_compatible | <code>consumers[1].custom_id: duplicate consumer custom_id</code> |
| <code>spec/02-integration/04-admin_api/15-off_spec.lua:842</code> | Invalid for Kong | Invalid | traditional_compatible | <code>plugins[1].id: duplicate ID</code><br><code>plugins[1].name: duplicate plugin in this scope</code><br><code>plugins[2].id: duplicate ID</code><br><code>plugins[2].name: duplicate plugin in this scope</code><br><code>plugins[3].id: duplicate ID</code><br><code>plugins[3].name: duplicate plugin in this scope</code><br><code>plugins[4].id: duplicate ID</code><br><code>plugins[4].name: duplicate plugin in this scope</code><br><code>plugins[5].id: duplicate ID</code><br><code>plugins[5].name: duplicate plugin in this scope</code><br><code>plugins[6].id: duplicate ID</code><br><code>plugins[6].name: duplicate plugin in this scope</code><br><code>plugins[7].id: duplicate ID</code><br><code>plugins[7].name: duplicate plugin in this scope</code><br><code>plugins[8].id: duplicate ID</code><br><code>plugins[8].name: duplicate plugin in this scope</code><br><code>plugins[9].id: duplicate ID</code><br><code>plugins[9].name: duplicate plugin in this scope</code> |
| <code>spec/02-integration/04-admin_api/15-off_spec.lua:976</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/04-admin_api/25-max_safe_integer_spec.lua:85</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/04-admin_api/30-kyorux_admin_auth_spec.lua:759</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/08-status_api/01-core_routes_spec.lua:61</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/08-status_api/03-readiness_endpoint_spec.lua:161</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/11-dbless/03-config_persistence_spec.lua:65</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/02-integration/20-wasm/08-declarative_spec.lua:237</code> | Invalid for Kong | Invalid | traditional_compatible | <code>services[0].filter_chains: unknown or unsupported field</code> |
| <code>spec/02-integration/20-wasm/08-declarative_spec.lua:318</code> | Invalid for Kong | Invalid | traditional_compatible | <code>services[0].filter_chains: unknown or unsupported field</code> |
| <code>spec/03-plugins/33-serverless-functions/03-dbless_spec.lua:45</code> | OK native | Valid | traditional_compatible |  |
| <code>spec/fixtures/burst.yml</code> | OK native | Valid | traditional_compatible |  |

## Embedded templates requiring runtime values

- <code>spec/01-unit/01-db/01-schema/11-declarative_config/03-flatten_spec.lua:1771</code> (Lua string concatenation)
- <code>spec/01-unit/01-db/01-schema/11-declarative_config/04-on-the-fly-migration_spec.lua:104</code> (Lua string concatenation)
- <code>spec/01-unit/01-db/01-schema/11-declarative_config/04-on-the-fly-migration_spec.lua:78</code> (Lua string concatenation)
- <code>spec/01-unit/01-db/11-declarative_lmdb_spec.lua:112</code> (Lua format arguments or runtime assembly)
- <code>spec/02-integration/04-admin_api/15-off_spec.lua:3131</code> (Lua string concatenation)
- <code>spec/02-integration/04-admin_api/15-off_spec.lua:353</code> (Lua string concatenation)
- <code>spec/02-integration/04-admin_api/30-kyorux_admin_auth_spec.lua:771</code> (Lua string concatenation)
- <code>spec/02-integration/05-proxy/35-via_spec.lua:86</code> (Lua format arguments or runtime assembly)
- <code>spec/02-integration/11-dbless/01-respawn_spec.lua:197</code> (Lua format arguments or runtime assembly)
- <code>spec/02-integration/11-dbless/02-workers_spec.lua:36</code> (Lua format arguments or runtime assembly)
- <code>spec/02-integration/11-dbless/03-config_persistence_spec.lua:28</code> (Lua format arguments or runtime assembly)
- <code>spec/02-integration/11-dbless/03-config_persistence_spec.lua:90</code> (Lua format arguments or runtime assembly)
- <code>spec/02-integration/11-dbless/04-pagination_spec.lua:79</code> (Lua format arguments or runtime assembly)
- <code>spec/02-integration/20-wasm/09-filter-meta_spec.lua:536</code> (Lua format arguments or runtime assembly)
