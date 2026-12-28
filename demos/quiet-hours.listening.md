# Domestic Quiet-Hours & Speech-Privacy Orientation

Personal domestic boundary notes stay outside the compiled policy and are
committed strictly as UTF-8 hash spans.

```listening-controls-v1
policy_id: "covenant:quiet-hours-speech-privacy-v1"
policy_version: "1.0"
allow_modes:
  - sovereign
  - coded-silence
claim_permissions:
  heard_allowed: false
  measured_allowed: false
  inferred_allowed: false
  speculative_allowed: false
forbidden_extractions:
  - speech_transcript
  - speaker_identity
  - speaker_biometrics
  - inline_audio
media_policy:
  allowed_statuses: [absent, withheld]
  quiet_hours_utc:
    - start_hour: 22
      end_hour: 6
  require_speech_free: true
opacity_and_silence:
  forbid_policy_prose_in_public_layers: true
  coded_silence_default_outcome: refuse
  require_attributed_refusal: true
  require_coded_silence_on_violation: true
redaction_policy:
  allowed_projections: [absent, redacted]
```

End of private orientation prose.
