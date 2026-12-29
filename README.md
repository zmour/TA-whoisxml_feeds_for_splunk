WhoisXML API Domain Feeds Add-on for Splunk

**Download:** [whoisxml-api-domain-feeds-add-on-for-splunk_100.tgz](https://github.com/zmour/TA-whoisxml_feeds_for_splunk/releases/latest)
Version 1.0.0 - Author: Ali Zemour (ali.zemour@gmail.com)

Collects the WhoisXML API newly registered, threat and typosquatting domain feeds through the vendor REST API (https://github.com/Azure/Azure-Sentinel/tree/master/Solutions/WhoisXML%20API/Data%20Connectors). Events are written as JSON (`sourcetype=whoisxml:nrd`, `sourcetype=whoisxml:threat-domains`, `sourcetype=whoisxml:typosquatting`); each input keeps a checkpoint so nothing is collected twice, retries 429 and 5xx errors with backoff, and sends every call through the add-on proxy. The API key is stored encrypted in Splunk and never written to events or logs.

INSTALLATION
Install on a heavy forwarder or on the search head (Splunk Cloud: IDM or Victoria search head). Add an account with the vendor API key, set the proxy if needed, then create an input.

USAGE
- `sourcetype=whoisxml:nrd`: newly registered domains.
- `sourcetype=whoisxml:threat-domains`: threat domains.
- `sourcetype=whoisxml:typosquatting`: typosquatting domains.
- Default interval: 5 minutes for event logs, 1 hour for analytics.

CONFIGURATION
Configuration page (Splunk add-on standard): Account (secrets are stored encrypted in Splunk), Proxy (used by every outbound request), Logging (log level).

SUPPORT
Developer supported: ali.zemour@gmail.com

## License

Apache-2.0. Bundled libraries keep their own license.
