# Implementation contract

indicator {type,value}; observation {source,source_record_id,indicator_id,seen_at,confidence,industry}; uniqueness(source,source_record_id). Preserve separate observations for corroboration.

Validate inputs, enforce resource ownership, use opaque identifiers, keep secrets out of logs, and define bounded timeouts and retries. Persist UTC timestamps and distinguish fixture observation time from processing time.
