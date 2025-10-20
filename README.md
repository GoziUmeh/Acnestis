# Acnestis

**Privacy-Preserving Biometric Identity Verification for Stacks Blockchain**

Acnestis is a novel DeFi primitive that enables sybil-resistant, privacy-preserving identity verification on the Stacks blockchain. By leveraging cryptographic commitments and nullifiers, Acnestis allows users to prove their unique identity without exposing sensitive biometric data on-chain.

## Table of Contents

- [Overview](#overview)
- [Key Features](#key-features)
- [Use Cases](#use-cases)
- [Architecture](#architecture)
- [Core Concepts](#core-concepts)
- [Contract Functions](#contract-functions)
- [Integration Guide](#integration-guide)
- [Economic Model](#economic-model)
- [Security Considerations](#security-considerations)
- [Development](#development)
- [License](#license)

## Overview

Acnestis solves one of Web3's fundamental challenges: proving unique humanity without surveillance. Traditional identity systems either compromise privacy or fail to prevent sybil attacks. Acnestis introduces a middle ground where:

- **Users maintain privacy** - Biometric data never touches the blockchain
- **Applications prevent sybil attacks** - Nullifiers ensure one person = one identity
- **Verifiers are incentivized** - Staking and reputation systems align interests
- **Disputes are resolvable** - Challenge mechanisms protect against fraud

## Key Features

### Privacy-First Design

- **Cryptographic Commitments**: Store only hash commitments, not actual biometric data
- **Nullifier System**: Prevent double-verification while maintaining anonymity
- **Zero-Knowledge Friendly**: Architecture supports ZK-proof integration
- **Off-Chain Verification**: Biometric matching happens off-chain with trusted verifiers

### Robust Security

- **Verifier Staking**: Minimum 1 STX stake required to become a verifier
- **Reputation System**: Track verifier performance with scores from 0-10,000
- **Slashing Mechanism**: 20% stake penalty for fraudulent verifications
- **Challenge System**: Community-driven dispute resolution
- **Cooldown Periods**: 144 blocks (~24 hours) between verifications

### Economic Sustainability

- **Verification Fees**: 0.01 STX per identity submission (configurable)
- **Refresh Fees**: 50% discount for extending verification validity
- **Treasury Management**: Accumulated fees fund ecosystem growth
- **Verifier Incentives**: Reputation bonuses for good actors

### Modular Architecture

- **Application Registry**: Easy integration for DApps
- **Verification Levels**: Granular confidence scores (0-10)
- **Expiry Management**: Time-bounded verifications (~1 year default)
- **Metadata Support**: Extensible with IPFS/Arweave URIs

## Use Cases

### Sybil-Resistant Airdrops

Ensure fair token distributions by verifying unique recipients. Each person can claim only once, preventing multi-account farming.

```clarity
;; Check if user is verified before airdrop claim
(is-verified user-principal)
```

### Quadratic Funding

Enable true quadratic voting in public goods funding. Acnestis prevents identity manipulation that undermines quadratic mechanisms.

```clarity
;; Require verification level 7+ for governance participation
(can-participate user governance-contract)
```

### Under-Collateralized Lending

Use verified identity as partial collateral supplement. Combine reputation scores with on-chain collateral for better capital efficiency.

```clarity
;; Check verification status and reputation
(get-verification-status borrower)
(get-user-reputation borrower)
```

### KYC-Compliant DeFi

Meet regulatory requirements while preserving user privacy. Applications can require verification without accessing personal data.

```clarity
;; Register app with required verification level
(register-application "DeFi Protocol" u8)
```

### DAO Governance

Implement "one person, one vote" systems that resist plutocracy. Verified identities enable fairer governance mechanisms.

```clarity
;; Validate voter eligibility
(use-verification voter-principal)
```

## Architecture

### System Components

**Users**: Submit identity commitments and get verified by approved verifiers. Pay fees for initial verification and renewals.

**Verifiers**: Stake STX tokens, perform off-chain biometric verification, submit cryptographic proofs on-chain. Earn reputation for accurate verifications.

**Applications**: DApps that integrate Acnestis for identity verification. Register with required verification levels and query user status.

**Governance**: Contract owner manages verifier approvals, fee adjustments, and treasury withdrawals. Can be upgraded to DAO governance.

### Data Flow

1. **User Registration**: User generates biometric hash off-chain, creates nullifier, submits commitment
2. **Verifier Assignment**: User connects with approved verifier for off-chain biometric matching
3. **Verification**: Verifier performs matching, generates proof, submits confidence score on-chain
4. **Application Access**: DApps query verification status and grant access based on level requirements
5. **Dispute Resolution**: Community challenges suspicious verifications, stake-based resolution

## Core Concepts

### Identity Commitments

A commitment is a cryptographic hash representing a user's biometric data without revealing it:

```clarity
{
    commitment-hash: (buff 32),      ;; Hash of biometric template
    nullifier: (buff 32),            ;; Unique identifier to prevent reuse
    verified-at: uint,               ;; Block height of verification
    expires-at: uint,                ;; Expiry block height
    verification-level: uint,        ;; Confidence score (0-10)
    metadata-uri: (string-ascii 256) ;; IPFS/Arweave link for additional data
}
```

### Nullifiers

Nullifiers prevent the same biometric data from being used for multiple identities:

- Generated from biometric hash using one-way function
- Registered globally when user submits commitment
- Checked before allowing new verifications
- Ensures one person = one identity across the ecosystem

### Verification Levels

Confidence scores from 0-10,000 mapped to levels 0-10:

- **Level 0-3**: Low confidence, limited applications
- **Level 4-6**: Medium confidence, most DApps
- **Level 7-8**: High confidence, governance and lending
- **Level 9-10**: Highest confidence, critical applications

Applications specify minimum required levels for participation.

### Reputation System

Both users and verifiers accumulate reputation:

**User Reputation**:
- Starts at 1,000 points
- +100 per successful verification
- +500 per successful challenge raised
- Decrements on failed challenges

**Verifier Reputation**:
- Starts at 5,000 points (minimum for approval)
- +10 per verification performed
- Halved when slashed for fraud
- Must maintain 5,000+ to verify

## Contract Functions

### User Functions

#### submit-identity-commitment

Submit a new identity commitment to the system.

```clarity
(submit-identity-commitment 
    commitment-hash     ;; (buff 32) - Hash of biometric template
    nullifier          ;; (buff 32) - Unique nullifier
    verification-type  ;; (string-ascii 32) - Type of biometric
    metadata-uri       ;; (string-ascii 256) - IPFS/Arweave URI
)
```

**Returns**: `(response bool uint)`
**Fee**: 0.01 STX (default, configurable)

#### refresh-verification

Extend the expiry of an existing verification.

```clarity
(refresh-verification 
    new-expiry ;; uint - New expiry block height
)
```

**Returns**: `(response bool uint)`
**Fee**: 0.005 STX (50% of verification fee)

#### revoke-verification

Revoke your own verification or allow contract owner to revoke.

```clarity
(revoke-verification 
    user ;; principal - User to revoke
)
```

**Returns**: `(response bool uint)`

### Verifier Functions

#### register-as-verifier

Register as a verifier by staking STX.

```clarity
(register-as-verifier 
    metadata-uri ;; (string-ascii 256) - Verifier information
)
```

**Returns**: `(response bool uint)`
**Stake Required**: 1 STX minimum

#### verify-identity

Submit verification proof for a user.

```clarity
(verify-identity 
    user              ;; principal - User being verified
    proof-hash        ;; (buff 32) - Cryptographic proof
    confidence-score  ;; uint - Score from 0-10,000
    verification-type ;; (string-ascii 32) - Verification method
)
```

**Returns**: `(response bool uint)`
**Requirements**: Approved verifier, sufficient reputation, cooldown elapsed

#### increase-verifier-stake

Add more stake to your verifier position.

```clarity
(increase-verifier-stake 
    amount ;; uint - Additional stake in microSTX
)
```

**Returns**: `(response bool uint)`

#### withdraw-verifier-stake

Withdraw stake after being deactivated (not slashed).

```clarity
(withdraw-verifier-stake)
```

**Returns**: `(response uint uint)`

### Application Functions

#### register-application

Register a DApp to use Acnestis verifications.

```clarity
(register-application 
    name           ;; (string-ascii 64) - Application name
    required-level ;; uint - Minimum verification level (0-10)
)
```

**Returns**: `(response bool uint)`

#### use-verification

Record usage of a user's verification (called by DApp).

```clarity
(use-verification 
    user ;; principal - User being verified
)
```

**Returns**: `(response bool uint)`
**Requirements**: User must be verified at required level

#### toggle-application-status

Enable or disable your application.

```clarity
(toggle-application-status 
    active ;; bool - Active status
)
```

**Returns**: `(response bool uint)`

### Challenge Functions

#### challenge-verification

Challenge a suspicious verification by staking.

```clarity
(challenge-verification 
    challenged-user ;; principal - User to challenge
    verifier        ;; principal - Verifier who verified
    stake-amount    ;; uint - Stake amount (min 0.1 STX)
)
```

**Returns**: `(response uint uint)` - Returns challenge ID
**Minimum Stake**: 0.1 STX

#### resolve-challenge

Resolve a challenge (owner only).

```clarity
(resolve-challenge 
    challenge-id ;; uint - Challenge identifier
    successful   ;; bool - Whether challenge succeeded
)
```

**Returns**: `(response bool uint)`
**Authority**: Contract owner only

### Read-Only Functions

#### is-verified

Check if a user has valid verification.

```clarity
(is-verified user) ;; principal
```

**Returns**: `bool`

#### get-verification-status

Get complete verification status for a user.

```clarity
(get-verification-status user) ;; principal
```

**Returns**: 
```clarity
(response {
    is-verified: bool,
    verification-level: uint,
    expires-at: uint,
    verified-at: uint
} uint)
```

#### can-participate

Check if user can participate in a specific application.

```clarity
(can-participate user app) ;; principal, principal
```

**Returns**: `(response bool uint)`

#### get-user-reputation

Get reputation score for a user.

```clarity
(get-user-reputation user) ;; principal
```

**Returns**: `(response uint uint)`

#### get-verifier-info

Get information about a verifier.

```clarity
(get-verifier-info verifier) ;; principal
```

**Returns**:
```clarity
(optional {
    approved: bool,
    stake: uint,
    reputation: uint,
    verifications-performed: uint,
    last-verification: uint,
    slashed: bool
})
```

## Integration Guide

### For DApp Developers

**Step 1: Register Your Application**

```clarity
(contract-call? .acnestis register-application 
    "My DeFi Protocol" 
    u7  ;; Require level 7+ verification
)
```

**Step 2: Check User Verification**

```clarity
(define-public (restricted-function (user principal))
    (begin
        ;; Verify user meets requirements
        (asserts! (unwrap! 
            (contract-call? .acnestis can-participate user (as-contract tx-sender))
            (err u1)
        ) (err u2))
        
        ;; Record usage
        (unwrap! (contract-call? .acnestis use-verification user) (err u3))
        
        ;; Your business logic here
        (ok true)
    )
)
```

**Step 3: Handle Verification Levels**

```clarity
(define-public (tiered-access (user principal))
    (let 
        (
            (level (unwrap! (contract-call? .acnestis get-verification-level user) (err u1)))
        )
        (if (>= level u8)
            (ok "premium-access")
            (if (>= level u5)
                (ok "standard-access")
                (ok "basic-access")
            )
        )
    )
)
```

### For Users

**Step 1: Generate Commitment Off-Chain**

Use a trusted client application to:
1. Capture biometric data (fingerprint, face, iris)
2. Generate cryptographic hash
3. Create unique nullifier
4. Prepare metadata (optional)

**Step 2: Submit Commitment**

```clarity
(contract-call? .acnestis submit-identity-commitment
    0x1234...  ;; commitment-hash
    0x5678...  ;; nullifier
    "fingerprint"
    "ipfs://Qm..."
)
```

**Step 3: Get Verified**

Connect with an approved verifier who will:
1. Perform biometric matching off-chain
2. Generate cryptographic proof
3. Submit verification on-chain

**Step 4: Use Across Applications**

Your verification is now valid across all integrated DApps for ~1 year.

### For Verifiers

**Step 1: Register and Stake**

```clarity
(contract-call? .acnestis register-as-verifier
    "ipfs://QmVerifierInfo..."
)
```

**Step 2: Get Approved**

Wait for contract governance to approve your verifier status.

**Step 3: Perform Verifications**

For each user:
1. Receive commitment from user
2. Perform off-chain biometric matching
3. Generate confidence score
4. Submit verification on-chain

```clarity
(contract-call? .acnestis verify-identity
    'ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM  ;; user
    0xabcd...  ;; proof-hash
    u8500      ;; 85% confidence = level 8
    "fingerprint"
)
```

**Step 4: Build Reputation**

Maintain high accuracy to increase reputation and avoid slashing.

## Economic Model

### Fee Structure

- **Identity Submission**: 0.01 STX per commitment
- **Verification Refresh**: 0.005 STX (50% discount)
- **Challenge Stake**: Minimum 0.1 STX
- **Verifier Stake**: Minimum 1 STX

### Revenue Distribution

All fees accumulate in the contract treasury for:
- Ecosystem development grants
- Security audits and bug bounties
- Verifier infrastructure support
- Community initiatives

### Verifier Economics

**Costs**:
- Initial stake: 1 STX minimum
- Infrastructure for biometric matching
- Time spent verifying users

**Benefits**:
- Reputation building
- Potential fee sharing (future upgrade)
- Priority access to verification requests
- Governance participation rights

### Challenge Economics

**Successful Challenge**:
- Challenger receives 2x their stake back
- Verifier loses 20% of total stake
- User verification is revoked
- Challenger reputation increases

**Failed Challenge**:
- Challenger loses stake to verifier
- Verifier reputation maintained
- User verification remains valid

## Security Considerations

### Privacy Protections

- **No On-Chain Biometrics**: Only cryptographic hashes stored
- **Nullifier Anonymity**: Cannot reverse-engineer from nullifier
- **Metadata Encryption**: Off-chain data should be encrypted
- **Verifier Blindness**: Verifiers cannot link multiple verifications

### Attack Vectors & Mitigations

**Sybil Attack**: Multiple identities from one person
- **Mitigation**: Nullifier system prevents reuse of biometric data

**Verifier Collusion**: Fake verifications for profit
- **Mitigation**: Staking, reputation, and challenge mechanisms

**Replay Attack**: Reuse of verification proofs
- **Mitigation**: Timestamp checks and block height validation

**Front-Running**: MEV attacks on verification submissions
- **Mitigation**: Commit-reveal schemes can be added in future versions

### Best Practices

1. **Use Multiple Verifiers**: Don't rely on single verifier for high-value applications
2. **Monitor Reputation**: Track verifier performance over time
3. **Set Appropriate Levels**: Higher value operations require higher verification levels
4. **Regular Audits**: Review verification patterns for anomalies
5. **Challenge Suspicious Activity**: Community vigilance prevents fraud

### Audit Status

Acnestis has not yet undergone a professional security audit. Use in production at your own risk. We recommend:

- Thorough testing on testnet
- Limited initial deployment
- Bug bounty program participation
- Regular security reviews

## Development

### Building and Deploying

**Compile the contract:**

```bash
clarinet check
```

**Run tests:**

```bash
clarinet test
```

**Deploy to testnet:**

```bash
clarinet deploy --testnet
```

**Deploy to mainnet:**

```bash
clarinet deploy --mainnet
```

### Testing

The contract includes comprehensive test coverage for:

- Identity commitment submission and validation
- Verifier registration and approval
- Verification process and reputation updates
- Challenge creation and resolution
- Application integration
- Edge cases and error handling

### Configuration

Key parameters can be updated by contract owner:

```clarity
;; Update verification fee
(contract-call? .acnestis update-verification-fee u20000) ;; 0.02 STX

;; Update governance threshold
(contract-call? .acnestis update-governance-threshold u8000) ;; 80%
```

### Extending Acnestis

The modular architecture allows for extensions:

- **ZK-Proof Integration**: Replace proof-hash with ZK-SNARK verifications
- **Multi-Factor Verification**: Combine multiple biometric types
- **Decentralized Verifier Network**: Replace owner approval with DAO voting
- **Cross-Chain Identity**: Bridge verifications to other blockchains
- **Verifier Marketplace**: Allow users to choose and rate verifiers

## Governance

### Current Model

The contract uses a simple owner-based governance:

- Verifier approvals
- Fee adjustments
- Challenge resolutions
- Treasury management

### Future DAO Governance

Planned upgrades include:

- Token-weighted voting for parameter changes
- Verifier approval voting
- Challenge jury system
- Treasury allocation proposals
- Protocol upgrade decisions

## Roadmap

### Phase 1: Core Functionality (Current)

- [x] Identity commitment system
- [x] Verifier staking and approval
- [x] Basic verification process
- [x] Application integration
- [x] Challenge mechanism

### Phase 2: Enhanced Privacy

- [ ] ZK-proof integration
- [ ] Homomorphic encryption support
- [ ] Multi-party computation for verifiers
- [ ] Enhanced metadata privacy

### Phase 3: Decentralization

- [ ] DAO governance implementation
- [ ] Decentralized verifier network
- [ ] Reputation-weighted voting
- [ ] Community treasury management

### Phase 4: Ecosystem Growth

- [ ] Cross-chain bridges
- [ ] Verifier SDK and tooling
- [ ] Mobile verification apps
- [ ] Enterprise integrations
