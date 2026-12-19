# Automation evidence bridge

An RPA workflow can submit an artifact to a specific GRC evidence request. AegisGRC hashes and stores the bytes and requires independent review before acceptance. A hash establishes byte integrity, not the truth of the artifact.

## Configure

1. Create the evidence request in the organization's GRC workspace.
2. As an organization administrator, open the automation evidence connector section, select the request and create a connector.
3. Copy the token when displayed. It is shown once. Store it in the RPA platform's secret store. Use HTTPS and never put the token in logs or URLs.
4. Configure the workflow to POST to `/api/automation/evidence/{orgId}/{connectorId}` with a bearer token. Replace the placeholders with the IDs returned at creation.
5. Have a different authorized reviewer validate the submitted artifact in the evidence workflow.

## Delivery

Send JSON with a stable `deliveryId`, a supported `contentType`, and canonical base64 in `base64`. Supported types are application/json, application/pdf, text/plain, text/csv and application/octet-stream. Maximum decoded size is 2 MiB.

For example, with the URL and token set as environment variables in a secure shell

```bash
python3 -c 'import base64,json; print(json.dumps({"deliveryId":"run-20261219-001","contentType":"application/pdf","base64":base64.b64encode(open("evidence.pdf","rb").read()).decode()}))' |
  curl --fail-with-body -X POST "$AEGIS_EVIDENCE_URL" \
    -H "Authorization: Bearer $AEGIS_CONNECTOR_TOKEN" \
    -H 'Content-Type: application/json' --data-binary @-
```

The response includes the version ID and SHA-256. Retrying the same delivery ID with identical bytes returns the same version. Reusing it with different bytes is rejected. Treat 401 as a credential problem, 429 as a rate limit and transient server errors as retryable with backoff.

## Operations

Tokens are stored as hashes and scoped to one organization and request. Revoke a connector in the workspace to stop further submissions. The creator must retain permission to submit evidence. The bridge is vendor-neutral and requires a configured external RPA workflow; no vendor account is automatically connected.
