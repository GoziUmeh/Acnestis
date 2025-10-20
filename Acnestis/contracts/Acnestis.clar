;; Acnestis - Privacy-Preserving Biometric Identity Verification
;; A novel DeFi primitive enabling sybil-resistant, privacy-preserving identity verification
;; Use cases: Quadratic funding, airdrops, governance, under-collateralized lending

;; ===================================
;; Constants & Error Codes
;; ===================================

(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-unauthorized (err u101))
(define-constant err-already-verified (err u102))
(define-constant err-not-verified (err u103))
(define-constant err-invalid-proof (err u104))
(define-constant err-expired (err u105))
(define-constant err-invalid-threshold (err u106))
(define-constant err-verifier-not-approved (err u107))
(define-constant err-already-exists (err u108))
(define-constant err-not-found (err u109))
(define-constant err-cooldown-active (err u110))
(define-constant err-invalid-nullifier (err u111))
(define-constant err-reputation-too-low (err u112))
(define-constant err-slashing-failed (err u113))
(define-constant err-insufficient-stake (err u114))

;; Configuration constants
(define-constant min-verifier-stake u1000000) ;; 1 STX in microSTX
(define-constant verification-cooldown u144) ;; ~24 hours in blocks
(define-constant max-reputation u10000)
(define-constant slashing-percentage u20) ;; 20% slash for malicious behavior

;; ===================================
;; Data Variables
;; ===================================

(define-data-var verification-count uint u0)
(define-data-var nullifier-nonce uint u0)
(define-data-var governance-threshold uint u7000) ;; 70% match threshold
(define-data-var verification-fee uint u10000) ;; 0.01 STX
(define-data-var treasury-balance uint u0)

;; ===================================
;; Data Maps
;; ===================================

;; Core identity verification storage
;; Uses cryptographic commitment instead of storing actual biometric data
(define-map identity-commitments
    principal
    {
        commitment-hash: (buff 32),
        nullifier: (buff 32),
        verified-at: uint,
        expires-at: uint,
        verification-level: uint,
        metadata-uri: (string-ascii 256)
    }
)

;; Nullifier registry to prevent double-verification with same biometric
(define-map nullifier-registry
    (buff 32)
    {
        used: bool,
        user: principal,
        timestamp: uint
    }
)

;; Approved verifiers (could be oracles, trusted entities, or decentralized network)
(define-map approved-verifiers
    principal
    {
        approved: bool,
        stake: uint,
        reputation: uint,
        verifications-performed: uint,
        last-verification: uint,
        slashed: bool
    }
)

;; Verification proofs submitted by verifiers
(define-map verification-proofs
    {verifier: principal, user: principal}
    {
        proof-hash: (buff 32),
        confidence-score: uint,
        timestamp: uint,
        verification-type: (string-ascii 32)
    }
)

;; User reputation scores based on verification history
(define-map user-reputation
    principal
    {
        score: uint,
        verifications: uint,
        challenges: uint,
        successful-challenges: uint
    }
)

;; Application registry - DApps that integrate with Acnestis
(define-map registered-applications
    principal
    {
        name: (string-ascii 64),
        required-level: uint,
        active: bool,
        verifications-used: uint
    }
)

;; Verification challenges for dispute resolution
(define-map verification-challenges
    uint
    {
        challenger: principal,
        challenged-user: principal,
        verifier: principal,
        stake: uint,
        resolved: bool,
        successful: bool,
        timestamp: uint
    }
)

(define-data-var challenge-counter uint u0)

;; ===================================
;; Private Helper Functions
;; ===================================

(define-private (is-valid-commitment (commitment (buff 32)))
    (> (len commitment) u0)
)

(define-private (calculate-reputation-bonus (verifications uint) (successful-rate uint))
    (/ (* verifications successful-rate) u100)
)

(define-private (is-verifier-eligible (verifier principal))
    (match (map-get? approved-verifiers verifier)
        verifier-data 
        (and 
            (get approved verifier-data)
            (not (get slashed verifier-data))
            (>= (get reputation verifier-data) u5000)
            (>= (get stake verifier-data) min-verifier-stake)
        )
        false
    )
)

(define-private (check-verification-cooldown (verifier principal))
    (match (map-get? approved-verifiers verifier)
        verifier-data
        (let ((last-verification (get last-verification verifier-data)))
            (or 
                (is-eq last-verification u0)
                (>= (- stacks-block-height last-verification) verification-cooldown)
            )
        )
        false
    )
)

(define-private (generate-verification-id (user principal) (verifier principal))
    (keccak256 (concat (concat (unwrap-panic (to-consensus-buff? user)) 
                               (unwrap-panic (to-consensus-buff? verifier)))
                       (unwrap-panic (to-consensus-buff? stacks-block-height))))
)

;; ===================================
;; Read-Only Functions
;; ===================================

(define-read-only (get-identity-commitment (user principal))
    (map-get? identity-commitments user)
)

(define-read-only (is-verified (user principal))
    (match (map-get? identity-commitments user)
        commitment
        (and 
            (> (get verified-at commitment) u0)
            (> (get expires-at commitment) stacks-block-height)
        )
        false
    )
)

(define-read-only (get-verification-level (user principal))
    (match (map-get? identity-commitments user)
        commitment (ok (get verification-level commitment))
        (err err-not-verified)
    )
)

(define-read-only (is-nullifier-used (nullifier (buff 32)))
    (match (map-get? nullifier-registry nullifier)
        entry (get used entry)
        false
    )
)

(define-read-only (get-verifier-info (verifier principal))
    (map-get? approved-verifiers verifier)
)

(define-read-only (get-user-reputation (user principal))
    (match (map-get? user-reputation user)
        rep (ok (get score rep))
        (ok u0)
    )
)

(define-read-only (get-verification-proof (verifier principal) (user principal))
    (map-get? verification-proofs {verifier: verifier, user: user})
)

(define-read-only (get-application-info (app principal))
    (map-get? registered-applications app)
)

(define-read-only (can-participate (user principal) (app principal))
    (match (map-get? registered-applications app)
        app-data
        (match (map-get? identity-commitments user)
            commitment
            (ok (and
                (get active app-data)
                (>= (get verification-level commitment) (get required-level app-data))
                (> (get expires-at commitment) stacks-block-height)
            ))
            (ok false)
        )
        (err err-not-found)
    )
)

(define-read-only (get-verification-count)
    (ok (var-get verification-count))
)

(define-read-only (get-governance-threshold)
    (ok (var-get governance-threshold))
)

(define-read-only (get-treasury-balance)
    (ok (var-get treasury-balance))
)

(define-read-only (get-challenge-info (challenge-id uint))
    (map-get? verification-challenges challenge-id)
)

;; ===================================
;; Verifier Management Functions
;; ===================================

(define-public (register-as-verifier (metadata-uri (string-ascii 256)))
    (let
        (
            (caller tx-sender)
        )
        (asserts! (is-none (map-get? approved-verifiers caller)) (err err-already-exists))
        
        ;; Require stake - transfer to contract
        (unwrap! (stx-transfer? min-verifier-stake caller (as-contract tx-sender)) (err err-unauthorized))
        
        (map-set approved-verifiers caller {
            approved: false,
            stake: min-verifier-stake,
            reputation: u5000,
            verifications-performed: u0,
            last-verification: u0,
            slashed: false
        })
        
        (ok true)
    )
)

(define-public (approve-verifier (verifier principal))
    (begin
        (asserts! (is-eq tx-sender contract-owner) (err err-owner-only))
        (match (map-get? approved-verifiers verifier)
            verifier-data
            (begin
                (map-set approved-verifiers verifier 
                    (merge verifier-data {approved: true}))
                (ok true)
            )
            (err err-not-found)
        )
    )
)

(define-public (increase-verifier-stake (amount uint))
    (let
        (
            (caller tx-sender)
        )
        (match (map-get? approved-verifiers caller)
            verifier-data
            (begin
                (unwrap! (stx-transfer? amount caller (as-contract tx-sender)) (err err-unauthorized))
                (map-set approved-verifiers caller
                    (merge verifier-data {
                        stake: (+ (get stake verifier-data) amount)
                    })
                )
                (ok true)
            )
            (err err-not-found)
        )
    )
)

(define-public (withdraw-verifier-stake)
    (let
        (
            (caller tx-sender)
        )
        (match (map-get? approved-verifiers caller)
            verifier-data
            (begin
                (asserts! (not (get approved verifier-data)) (err err-unauthorized))
                (asserts! (not (get slashed verifier-data)) (err err-unauthorized))
                
                (unwrap! (as-contract (stx-transfer? (get stake verifier-data) tx-sender caller)) (err err-unauthorized))
                
                (map-delete approved-verifiers caller)
                (ok (get stake verifier-data))
            )
            (err err-not-found)
        )
    )
)

;; ===================================
;; Core Verification Functions
;; ===================================

(define-public (submit-identity-commitment 
    (commitment-hash (buff 32))
    (nullifier (buff 32))
    (verification-type (string-ascii 32))
    (metadata-uri (string-ascii 256)))
    (let
        (
            (caller tx-sender)
            (expiry (+ stacks-block-height u52560)) ;; ~1 year
        )
        ;; Validate inputs
        (asserts! (is-valid-commitment commitment-hash) (err err-invalid-proof))
        (asserts! (not (is-nullifier-used nullifier)) (err err-invalid-nullifier))
        (asserts! (is-none (map-get? identity-commitments caller)) (err err-already-verified))
        
        ;; Pay verification fee
        (unwrap! (stx-transfer? (var-get verification-fee) caller (as-contract tx-sender)) (err err-unauthorized))
        (var-set treasury-balance (+ (var-get treasury-balance) (var-get verification-fee)))
        
        ;; Register nullifier
        (map-set nullifier-registry nullifier {
            used: true,
            user: caller,
            timestamp: stacks-block-height
        })
        
        ;; Store commitment (not verified yet)
        (map-set identity-commitments caller {
            commitment-hash: commitment-hash,
            nullifier: nullifier,
            verified-at: u0,
            expires-at: expiry,
            verification-level: u0,
            metadata-uri: metadata-uri
        })
        
        ;; Initialize reputation
        (map-set user-reputation caller {
            score: u1000,
            verifications: u0,
            challenges: u0,
            successful-challenges: u0
        })
        
        (ok true)
    )
)

(define-public (verify-identity 
    (user principal)
    (proof-hash (buff 32))
    (confidence-score uint)
    (verification-type (string-ascii 32)))
    (let
        (
            (verifier tx-sender)
            (verification-level (/ confidence-score u1000))
        )
        ;; Validate verifier eligibility
        (asserts! (is-verifier-eligible verifier) (err err-verifier-not-approved))
        (asserts! (check-verification-cooldown verifier) (err err-cooldown-active))
        (asserts! (<= confidence-score u10000) (err err-invalid-threshold))
        
        ;; Get user commitment
        (match (map-get? identity-commitments user)
            commitment
            (begin
                ;; Update commitment with verification
                (map-set identity-commitments user
                    (merge commitment {
                        verified-at: stacks-block-height,
                        verification-level: verification-level
                    })
                )
                
                ;; Store proof
                (map-set verification-proofs {verifier: verifier, user: user} {
                    proof-hash: proof-hash,
                    confidence-score: confidence-score,
                    timestamp: stacks-block-height,
                    verification-type: verification-type
                })
                
                ;; Update verifier stats
                (match (map-get? approved-verifiers verifier)
                    verifier-data
                    (map-set approved-verifiers verifier
                        (merge verifier-data {
                            verifications-performed: (+ (get verifications-performed verifier-data) u1),
                            last-verification: stacks-block-height,
                            reputation: (+ (get reputation verifier-data) u10)
                        })
                    )
                    false
                )
                
                ;; Update user reputation
                (match (map-get? user-reputation user)
                    rep-data
                    (map-set user-reputation user
                        (merge rep-data {
                            verifications: (+ (get verifications rep-data) u1),
                            score: (+ (get score rep-data) u100)
                        })
                    )
                    false
                )
                
                ;; Increment global counter
                (var-set verification-count (+ (var-get verification-count) u1))
                
                (ok true)
            )
            (err err-not-found)
        )
    )
)

(define-public (revoke-verification (user principal))
    (begin
        (asserts! (or 
            (is-eq tx-sender contract-owner)
            (is-eq tx-sender user)
        ) (err err-unauthorized))
        
        (match (map-get? identity-commitments user)
            commitment
            (begin
                (map-set identity-commitments user
                    (merge commitment {
                        verified-at: u0,
                        verification-level: u0,
                        expires-at: stacks-block-height
                    })
                )
                (ok true)
            )
            (err err-not-found)
        )
    )
)

;; ===================================
;; Challenge & Dispute Functions
;; ===================================

(define-public (challenge-verification (challenged-user principal) (verifier principal) (stake-amount uint))
    (let
        (
            (challenger tx-sender)
            (challenge-id (var-get challenge-counter))
        )
        (asserts! (>= stake-amount u100000) (err err-insufficient-stake))
        (asserts! (is-verified challenged-user) (err err-not-verified))
        
        ;; Transfer challenge stake
        (unwrap! (stx-transfer? stake-amount challenger (as-contract tx-sender)) (err err-unauthorized))
        
        ;; Create challenge
        (map-set verification-challenges challenge-id {
            challenger: challenger,
            challenged-user: challenged-user,
            verifier: verifier,
            stake: stake-amount,
            resolved: false,
            successful: false,
            timestamp: stacks-block-height
        })
        
        (var-set challenge-counter (+ challenge-id u1))
        
        ;; Update user stats
        (match (map-get? user-reputation challenged-user)
            rep-data
            (map-set user-reputation challenged-user
                (merge rep-data {
                    challenges: (+ (get challenges rep-data) u1)
                })
            )
            false
        )
        
        (ok challenge-id)
    )
)

(define-public (resolve-challenge (challenge-id uint) (successful bool))
    (begin
        (asserts! (is-eq tx-sender contract-owner) (err err-owner-only))
        
        (match (map-get? verification-challenges challenge-id)
            challenge-data
            (begin
                (asserts! (not (get resolved challenge-data)) (err err-already-exists))
                
                (map-set verification-challenges challenge-id
                    (merge challenge-data {
                        resolved: true,
                        successful: successful
                    })
                )
                
                (if successful
                    ;; Challenge successful - slash verifier, reward challenger
                    (begin
                        (unwrap! (slash-verifier (get verifier challenge-data)) (err err-slashing-failed))
                        (unwrap! (as-contract (stx-transfer? 
                            (* (get stake challenge-data) u2) 
                            tx-sender 
                            (get challenger challenge-data))) (err err-unauthorized))
                        
                        ;; Revoke user verification
                        (unwrap! (revoke-verification (get challenged-user challenge-data)) (err err-unauthorized))
                        
                        ;; Update challenger reputation
                        (match (map-get? user-reputation (get challenger challenge-data))
                            rep-data
                            (map-set user-reputation (get challenger challenge-data)
                                (merge rep-data {
                                    successful-challenges: (+ (get successful-challenges rep-data) u1),
                                    score: (+ (get score rep-data) u500)
                                })
                            )
                            false
                        )
                        (ok true)
                    )
                    ;; Challenge failed - return stake to verifier
                    (begin
                        (unwrap! (as-contract (stx-transfer? 
                            (get stake challenge-data) 
                            tx-sender 
                            (get verifier challenge-data))) (err err-unauthorized))
                        (ok true)
                    )
                )
            )
            (err err-not-found)
        )
    )
)

(define-private (slash-verifier (verifier principal))
    (match (map-get? approved-verifiers verifier)
        verifier-data
        (let
            (
                (slash-amount (/ (* (get stake verifier-data) slashing-percentage) u100))
                (remaining-stake (- (get stake verifier-data) slash-amount))
            )
            ;; Update verifier data
            (map-set approved-verifiers verifier
                (merge verifier-data {
                    stake: remaining-stake,
                    reputation: (/ (get reputation verifier-data) u2),
                    slashed: true,
                    approved: false
                })
            )
            
            ;; Transfer slashed amount to treasury
            (var-set treasury-balance (+ (var-get treasury-balance) slash-amount))
            
            (ok true)
        )
        (err err-not-found)
    )
)

;; ===================================
;; Application Integration Functions
;; ===================================

(define-public (register-application 
    (name (string-ascii 64))
    (required-level uint))
    (let
        (
            (app tx-sender)
        )
        (asserts! (is-none (map-get? registered-applications app)) (err err-already-exists))
        (asserts! (<= required-level u10) (err err-invalid-threshold))
        
        (map-set registered-applications app {
            name: name,
            required-level: required-level,
            active: true,
            verifications-used: u0
        })
        
        (ok true)
    )
)

(define-public (use-verification (user principal))
    (let
        (
            (app tx-sender)
        )
        (asserts! (is-verified user) (err err-not-verified))
        
        (match (map-get? registered-applications app)
            app-data
            (begin
                (asserts! (get active app-data) (err err-unauthorized))
                
                (match (map-get? identity-commitments user)
                    commitment
                    (begin
                        (asserts! (>= (get verification-level commitment) (get required-level app-data)) 
                            (err err-invalid-threshold))
                        
                        ;; Increment usage counter
                        (map-set registered-applications app
                            (merge app-data {
                                verifications-used: (+ (get verifications-used app-data) u1)
                            })
                        )
                        
                        (ok true)
                    )
                    (err err-not-verified)
                )
            )
            (err err-not-found)
        )
    )
)

(define-public (toggle-application-status (active bool))
    (let
        (
            (app tx-sender)
        )
        (match (map-get? registered-applications app)
            app-data
            (begin
                (map-set registered-applications app
                    (merge app-data {active: active}))
                (ok true)
            )
            (err err-not-found)
        )
    )
)

;; ===================================
;; Governance Functions
;; ===================================

(define-public (update-governance-threshold (new-threshold uint))
    (begin
        (asserts! (is-eq tx-sender contract-owner) (err err-owner-only))
        (asserts! (<= new-threshold u10000) (err err-invalid-threshold))
        (var-set governance-threshold new-threshold)
        (ok true)
    )
)

(define-public (update-verification-fee (new-fee uint))
    (begin
        (asserts! (is-eq tx-sender contract-owner) (err err-owner-only))
        (var-set verification-fee new-fee)
        (ok true)
    )
)

(define-public (withdraw-treasury (amount uint) (recipient principal))
    (begin
        (asserts! (is-eq tx-sender contract-owner) (err err-owner-only))
        (asserts! (<= amount (var-get treasury-balance)) (err err-insufficient-stake))
        
        (unwrap! (as-contract (stx-transfer? amount tx-sender recipient)) (err err-unauthorized))
        (var-set treasury-balance (- (var-get treasury-balance) amount))
        
        (ok true)
    )
)

;; ===================================
;; Utility Functions
;; ===================================

(define-public (refresh-verification (new-expiry uint))
    (let
        (
            (user tx-sender)
        )
        (match (map-get? identity-commitments user)
            commitment
            (begin
                (asserts! (is-verified user) (err err-not-verified))
                (asserts! (> new-expiry stacks-block-height) (err err-expired))
                
                ;; Pay refresh fee
                (unwrap! (stx-transfer? (/ (var-get verification-fee) u2) user (as-contract tx-sender)) (err err-unauthorized))
                (var-set treasury-balance (+ (var-get treasury-balance) (/ (var-get verification-fee) u2)))
                
                (map-set identity-commitments user
                    (merge commitment {expires-at: new-expiry}))
                (ok true)
            )
            (err err-not-found)
        )
    )
)

(define-read-only (get-verification-status (user principal))
    (match (map-get? identity-commitments user)
        commitment
        (ok {
            is-verified: (and 
                (> (get verified-at commitment) u0)
                (> (get expires-at commitment) stacks-block-height)),
            verification-level: (get verification-level commitment),
            expires-at: (get expires-at commitment),
            verified-at: (get verified-at commitment)
        })
        (err err-not-found)
    )
)