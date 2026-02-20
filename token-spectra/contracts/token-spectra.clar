;; TokenSpectra - Zero-Knowledge Identity Verification Platform

;; CONSTANTS

(define-constant CONTRACT-OWNER tx-sender)

(define-constant ERR-NOT-AUTHORIZED        (err u100))
(define-constant ERR-CREDENTIAL-EXISTS     (err u101))
(define-constant ERR-CREDENTIAL-NOT-FOUND  (err u102))
(define-constant ERR-INVALID-PROOF         (err u103))
(define-constant ERR-CHALLENGE-NOT-FOUND   (err u104))
(define-constant ERR-ALREADY-ATTESTED      (err u105))
(define-constant ERR-SELF-ATTEST           (err u106))
(define-constant ERR-INVALID-RANGE         (err u107))

;; Credential types supported by the platform
(define-constant CRED-TYPE-AGE        u1)
(define-constant CRED-TYPE-EDUCATION  u2)
(define-constant CRED-TYPE-EMPLOYMENT u3)
(define-constant CRED-TYPE-INCOME     u4)

;; Reputation thresholds
(define-constant MIN-ATTESTATIONS-FOR-TRUST u3)
(define-constant MAX-REPUTATION-SCORE       u1000)

;; ============================================================
;; DATA MAPS AND VARS
;; ============================================================

;; Tracks the next available credential ID
(define-data-var credential-nonce uint u0)

;; Tracks the next available challenge ID
(define-data-var challenge-nonce uint u0)

;; Spectral credential registry
;; Maps a user principal to their spectral token hash (credential genesis layer)
(define-map spectral-credentials
  { owner: principal, cred-type: uint }
  {
    spectral-hash:   (buff 32),   ;; hash of the encrypted credential data
    min-range:       uint,        ;; lower bound of the proven attribute range
    max-range:       uint,        ;; upper bound of the proven attribute range
    issued-at:       uint,        ;; block height at issuance
    revoked:         bool
  }
)

;; Verification challenge registry (Verification Nexus Layer)
;; Verifiers post a challenge; users respond with a ZK proof
(define-map verification-challenges
  { challenge-id: uint }
  {
    verifier:      principal,
    subject:       principal,
    cred-type:     uint,
    required-min:  uint,         ;; verifier requires attribute >= required-min
    required-max:  uint,         ;; verifier requires attribute <= required-max
    proof-hash:    (optional (buff 32)), ;; filled by subject on response
    verified:      bool,
    created-at:    uint
  }
)

;; Index: subject => list of open challenge IDs (max 10 concurrent)
(define-map subject-challenges
  { subject: principal }
  { challenge-ids: (list 10 uint) }
)

;; Reputation scores (Reputation Crystallization Layer)
(define-map reputation-scores
  { subject: principal }
  {
    score:             uint,
    attestation-count: uint
  }
)

;; Peer attestation registry - prevents double attestation
(define-map peer-attestations
  { attester: principal, subject: principal }
  { attested-at: uint }
)

;; ============================================================
;; PRIVATE HELPERS
;; ============================================================

;; Derive a spectral commitment from a hash and range bounds.
;; In a production system this would integrate with an off-chain
;; ZK prover; here we use an on-chain hash as a placeholder.
(define-private (compute-spectral-commitment
    (spectral-hash (buff 32))
    (min-range     uint)
    (max-range     uint))
  (sha256 (concat spectral-hash
            (concat (unwrap-panic (to-consensus-buff? min-range))
                    (unwrap-panic (to-consensus-buff? max-range)))))
)

;; Validate that a proof-hash satisfies the challenge range constraints.
;; The proof is considered valid when the credential range fully covers
;; the verifier-required range (range subsumption check).
(define-private (validate-proof
    (cred-min     uint)
    (cred-max     uint)
    (req-min      uint)
    (req-max      uint)
    (proof-hash   (buff 32))
    (spectral-hash (buff 32)))
  (let ((commitment (compute-spectral-commitment spectral-hash cred-min cred-max)))
    (and
      (<= cred-min req-min)
      (>= cred-max req-max)
      (is-eq commitment proof-hash))
  )
)

(define-private (get-reputation-or-default (subject principal))
  (default-to
    { score: u0, attestation-count: u0 }
    (map-get? reputation-scores { subject: subject }))
)

;; ============================================================
;; CREDENTIAL GENESIS LAYER
;; ============================================================

;; Register a new spectral credential for the caller.
;; spectral-hash: sha256 of the off-chain encrypted credential blob
;; cred-type:     one of the CRED-TYPE-* constants
;; min-range / max-range: the proven attribute range (e.g. age 18-99)
(define-public (register-credential
    (cred-type     uint)
    (spectral-hash (buff 32))
    (min-range     uint)
    (max-range     uint))
  (let ((owner tx-sender))
    (asserts! (<= min-range max-range) ERR-INVALID-RANGE)
    (asserts!
      (is-none (map-get? spectral-credentials { owner: owner, cred-type: cred-type }))
      ERR-CREDENTIAL-EXISTS)
    (map-set spectral-credentials
      { owner: owner, cred-type: cred-type }
      {
        spectral-hash: spectral-hash,
        min-range:     min-range,
        max-range:     max-range,
        issued-at:     block-height,
        revoked:       false
      })
    (ok true)
  )
)

;; Revoke an existing credential (owner only)
(define-public (revoke-credential (cred-type uint))
  (let ((entry (unwrap! (map-get? spectral-credentials
                          { owner: tx-sender, cred-type: cred-type })
                        ERR-CREDENTIAL-NOT-FOUND)))
    (map-set spectral-credentials
      { owner: tx-sender, cred-type: cred-type }
      (merge entry { revoked: true }))
    (ok true)
  )
)

;; Read-only: retrieve a spectral credential record
(define-read-only (get-credential (owner principal) (cred-type uint))
  (map-get? spectral-credentials { owner: owner, cred-type: cred-type })
)

;; ============================================================
;; VERIFICATION NEXUS LAYER
;; ============================================================

;; Verifier posts a challenge requesting the subject to prove a
;; credential attribute falls within [required-min, required-max].
(define-public (post-challenge
    (subject      principal)
    (cred-type    uint)
    (required-min uint)
    (required-max uint))
  (let (
    (challenge-id (var-get challenge-nonce))
    (existing     (default-to
                    { challenge-ids: (list) }
                    (map-get? subject-challenges { subject: subject })))
  )
    (asserts! (<= required-min required-max) ERR-INVALID-RANGE)
    (var-set challenge-nonce (+ challenge-id u1))
    (map-set verification-challenges
      { challenge-id: challenge-id }
      {
        verifier:     tx-sender,
        subject:      subject,
        cred-type:    cred-type,
        required-min: required-min,
        required-max: required-max,
        proof-hash:   none,
        verified:     false,
        created-at:   block-height
      })
    ;; Append challenge ID to subject index (capped at 10)
    (map-set subject-challenges
      { subject: subject }
      { challenge-ids:
          (unwrap-panic
            (as-max-len?
              (append (get challenge-ids existing) challenge-id)
              u10)) })
    (ok challenge-id)
  )
)

;; Subject responds to a challenge by submitting a ZK proof hash.
;; proof-hash must equal compute-spectral-commitment(spectral-hash, cred-min, cred-max)
;; and the credential range must subsume the required range.
(define-public (respond-to-challenge
    (challenge-id uint)
    (proof-hash   (buff 32)))
  (let (
    (challenge (unwrap! (map-get? verification-challenges { challenge-id: challenge-id })
                        ERR-CHALLENGE-NOT-FOUND))
    (cred      (unwrap! (map-get? spectral-credentials
                          { owner: tx-sender,
                            cred-type: (get cred-type challenge) })
                        ERR-CREDENTIAL-NOT-FOUND))
  )
    (asserts! (is-eq tx-sender (get subject challenge)) ERR-NOT-AUTHORIZED)
    (asserts! (not (get revoked cred))                  ERR-INVALID-PROOF)
    (let ((valid (validate-proof
                   (get min-range cred)
                   (get max-range cred)
                   (get required-min challenge)
                   (get required-max challenge)
                   proof-hash
                   (get spectral-hash cred))))
      (asserts! valid ERR-INVALID-PROOF)
      (map-set verification-challenges
        { challenge-id: challenge-id }
        (merge challenge { proof-hash: (some proof-hash), verified: true }))
      (ok true)
    )
  )
)

;; Read-only: check whether a challenge has been successfully verified
(define-read-only (is-challenge-verified (challenge-id uint))
  (match (map-get? verification-challenges { challenge-id: challenge-id })
    challenge (ok (get verified challenge))
    ERR-CHALLENGE-NOT-FOUND)
)

;; Read-only: retrieve full challenge details
(define-read-only (get-challenge (challenge-id uint))
  (map-get? verification-challenges { challenge-id: challenge-id })
)

;; ============================================================
;; REPUTATION CRYSTALLIZATION LAYER
;; ============================================================

;; Peer attestation: any principal can attest to another's trustworthiness
;; once per subject. Attestation increases the subject's reputation score.
(define-public (attest-peer (subject principal))
  (let (
    (attester tx-sender)
    (rep      (get-reputation-or-default subject))
  )
    (asserts! (not (is-eq attester subject))             ERR-SELF-ATTEST)
    (asserts!
      (is-none (map-get? peer-attestations { attester: attester, subject: subject }))
      ERR-ALREADY-ATTESTED)
    (map-set peer-attestations
      { attester: attester, subject: subject }
      { attested-at: block-height })
    (let (
      (new-count (+ (get attestation-count rep) u1))
      (new-score (if (>= new-count MIN-ATTESTATIONS-FOR-TRUST)
                   (let ((incremented (+ (get score rep) u10)))
                     (if (> incremented MAX-REPUTATION-SCORE)
                       MAX-REPUTATION-SCORE
                       incremented))
                   (get score rep)))
    )
      (map-set reputation-scores
        { subject: subject }
        { score: new-score, attestation-count: new-count })
      (ok new-score)
    )
  )
)

;; Read-only: retrieve reputation score for a principal
(define-read-only (get-reputation (subject principal))
  (ok (get-reputation-or-default subject))
)

;; Read-only: check whether the attester has already attested to the subject
(define-read-only (has-attested (attester principal) (subject principal))
  (is-some (map-get? peer-attestations { attester: attester, subject: subject }))
)

;; ============================================================
;; ADMIN
;; ============================================================

;; Owner-only: emergency credential revocation (e.g. compromised key)
(define-public (admin-revoke-credential (owner principal) (cred-type uint))
  (begin
    (asserts! (is-eq tx-sender CONTRACT-OWNER) ERR-NOT-AUTHORIZED)
    (let ((entry (unwrap! (map-get? spectral-credentials
                            { owner: owner, cred-type: cred-type })
                          ERR-CREDENTIAL-NOT-FOUND)))
      (map-set spectral-credentials
        { owner: owner, cred-type: cred-type }
        (merge entry { revoked: true }))
      (ok true)
    )
  )
)
