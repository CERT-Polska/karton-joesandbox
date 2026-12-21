# karton-joesandbox

[Joe Sandbox](https://www.joesecurity.org/) integration with [Karton](https://github.com/CERT-Polska/karton).

Its job is to take a task with a sample to analyze, submit it to Joe Sandbox and bring
the results back to the Karton pipeline: unpacked files and memory dumps are pushed
for further processing, reports are stored in S3 and analysis results are attached
to the sample as the `joesandbox-results` attribute.

**Consumes:**
```json
{
    "type": "joesandbox"
},
{
    "type": "joesandbox-submission"
}
```

**Produces:**
```json
{
    "type": "joesandbox-submission"
},
{
    "type": "sample",
    "stage": "analyzed"
},
{
    "type": "analysis"
}
```

Result payload for `type="sample", stage="analyzed"` follows the scheme below:

```json
{
    "sample": ...,
    "attributes": {
        "joesandbox-results": [{
            "karton_id": "<root uid>",
            "submission_id": "<JoeSandbox submission id>",
            "webid": "<Most relevant webid for analysis>",
            "run": 0,  // Most relevant run number for analysis
            "threatname": "Threat name",
            "score": 92, // Threat score (100 is max)
            "detection": "Malicious", // Detection verdict
        }],
    },
},
```

Emitted `type="analysis"` contains payload scheme expected by [karton-config-extractor](https://github.com/CERT-Polska/karton-config-extractor)

```json
{
    "sample": Resource,
    "dumps.zip": Resource, // Resource with zipped dumps from JoeSandbox
    "dumps_metadata": [
        {"filename": <dump1_filename>, "base_address": <dump1_base_address>},
        {"filename": <dump2_filename>, "base_address": <dump2_base_address>},
        {"filename": <dump3_filename>, "base_address": <dump3_base_address>},
        ...
    ],
}
```

## Usage

Make sure you have set up the core Karton system: https://github.com/CERT-Polska/karton

Modify your `karton.ini` configuration to point at your Karton instance and set the
`joesandbox` section (see [Configuration](#configuration)), then:

```shell
$ pip install karton-joesandbox

$ karton-joesandbox
```

## Configuration

The service reads its own `[joesandbox]` section from `karton.ini`:

```diff
 ...

+ [joesandbox]
+ apiurl = https://jbxcloud.joesecurity.org/api/
+ apikey = <redacted>
+ s3_bucket = joesandbox
+ s3_access_key = <access key>
+ s3_secret_key = <secret key>
```

You can find your apikey [here](https://jbxcloud.joesecurity.org/settings#tab5).
The `s3_bucket` will be shared between `karton-joesandbox` and `mwdb-plugin-joesandbox`,
so make sure you specify the same one in `mwdb.ini` when using `mwdb-plugin-joesandbox`
for frontend.

If you use S3-compatible storage other than AWS S3, set the optional `s3_address`
parameter (e.g. `http://silo:9000`). Otherwise the default AWS S3 endpoints are used.

Optionally, you can set some submission parameters.
You can see possible options under [/v2/submission/new](https://jbxcloud.joesecurity.org/userguide?sphinxurl=usage/webapi.html#v2-submission-new) section.

```diff
 ...
+ [submission.params]
+ language-and-locale = Polish - Poland
+ analysis-time = 500
+ systems[] = w10x64_office
```

Karton connection details (Gateway URL, S3, authorization tokens) go to `karton.ini`,
see the [service configuration docs](https://karton-core.readthedocs.io/en/latest/service_configuration.html).

**Authorization (Karton 6.1+):** if your Karton instance enforces service authorization,
generate the claims specification for this service and issue a token:

```shell
$ karton-auth claims karton.joesandbox | karton-auth issue
```

See [getting started](https://karton-core.readthedocs.io/en/latest/getting_started.html#service-configuration)
for the full flow (keypair generation, JWKS for the Gateway, token placement in `karton.ini`).

**Network:** apart from the Karton backend itself, the only outgoing connections this
service makes are to the Joe Sandbox API (`apiurl`) and to the S3-compatible storage
configured in the `joesandbox` section.

<img width="1920" height="428" alt="image" src="https://github.com/user-attachments/assets/e3af9bd8-72aa-4472-86f4-9364ab53bc35" />
