;; Cross-Chain Bridge Escrow with Multi-Chain Support
;; Enables secure fund transfers across multiple blockchain networks

(define-constant BRIDGE_ADMIN tx-sender)
(define-constant ERR_ADMIN_ONLY (err u400))
(define-constant ERR_UNAUTHORIZED_BRIDGE (err u401))
(define-constant ERR_BRIDGE_NOT_FOUND (err u402))
(define-constant ERR_INSUFFICIENT_LIQUIDITY (err u403))
(define-constant ERR_INVALID_AMOUNT (err u404))
(define-constant ERR_BRIDGE_ACTIVE (err u405))
(define-constant ERR_BRIDGE_INACTIVE (err u406))
(define-constant ERR_INVALID_CHAIN (err u407))
(define-constant ERR_INVALID_ADDRESS (err u408))
(define-constant ERR_BRIDGE_PAUSED (err u409))
(define-constant ERR_INVALID_PROOF (err u410))
(define-constant ERR_TRANSFER_FAILED (err u411))
(define-constant ERR_INVALID_METADATA (err u412))
(define-constant ERR_INVALID_CHAIN_NAME (err u413))
(define-constant ERR_INVALID_CONFIRMATION (err u414))
(define-constant ERR_INVALID_FEE_MULTIPLIER (err u415))

;; Bridge states
(define-constant BRIDGE_INITIATED u1)
(define-constant BRIDGE_LOCKED u2)
(define-constant BRIDGE_CONFIRMED u3)
(define-constant BRIDGE_RELEASED u4)
(define-constant BRIDGE_FAILED u5)

;; Chain identifiers
(define-constant CHAIN_STACKS u1)
(define-constant CHAIN_ETHEREUM u2)
(define-constant CHAIN_POLYGON u3)
(define-constant CHAIN_ARBITRUM u4)

;; Configuration
(define-constant MAX_BRIDGE_AMOUNT u1000000000000)
(define-constant MIN_BRIDGE_AMOUNT u1000)
(define-constant BRIDGE_FEE_BPS u50)
(define-constant CONFIRMATION_BLOCKS u100)
(define-constant METADATA_MAX_LEN u300)
(define-constant CHAIN_NAME_MAX_LEN u50)
(define-constant MIN_CONFIRMATION u1)
(define-constant MAX_CONFIRMATION u1000)
(define-constant MIN_FEE_MULTIPLIER u1)
(define-constant MAX_FEE_MULTIPLIER u10000)

;; Bridge state
(define-data-var bridge-paused bool false)
(define-data-var next-bridge-id uint u1)
(define-data-var total-bridges uint u0)
(define-data-var total-bridge-volume uint u0)
(define-data-var bridge-fees-collected uint u0)
(define-data-var fee-rate uint BRIDGE_FEE_BPS)
(define-data-var bridge-liquidity uint u0)

;; Bridge transfer structure
(define-map bridge-transfers
  uint
  {
    sender: principal,
    recipient-address: (string-ascii 100),
    source-chain: uint,
    destination-chain: uint,
    amount: uint,
    bridge-fee: uint,
    metadata: (string-ascii 300),
    state: uint,
    created-block: uint,
    locked-block: (optional uint),
    confirmed-block: (optional uint),
    released-block: (optional uint),
    cross-chain-tx-hash: (optional (string-ascii 100)),
    confirmation-count: uint
  }
)

;; Chain configuration
(define-map chain-config
  uint
  {
    chain-name: (string-ascii 50),
    is-active: bool,
    min-confirmation: uint,
    fee-multiplier: uint,
    liquidity-available: uint
  }
)

;; Bridge validator registry
(define-map bridge-validators
  principal
  {
    is-active: bool,
    joined-block: uint,
    validations-count: uint,
    reputation-score: uint
  }
)

;; Cross-chain transaction tracking
(define-map cross-chain-txs
  (string-ascii 100)
  {
    bridge-id: uint,
    validator: principal,
    validation-block: uint,
    is-valid: bool
  }
)

;; Security: Check if bridge is paused
(define-private (is-bridge-paused)
  (var-get bridge-paused)
)

;; Security: Verify admin
(define-private (is-admin)
  (is-eq tx-sender BRIDGE_ADMIN)
)

;; Security: Check if chain is active
(define-private (is-chain-active (chain-id uint))
  (match (map-get? chain-config chain-id)
    config (get is-active config)
    false
  )
)

;; Optimization: Calculate bridge fee
(define-private (calculate-bridge-fee (amount uint))
  (/ (* amount (var-get fee-rate)) u10000)
)

;; Added validation for chain name
(define-private (validate-chain-name (name (string-ascii 50)))
  (and
    (> (len name) u0)
    (<= (len name) CHAIN_NAME_MAX_LEN)
  )
)

;; Added validation for confirmation count
(define-private (validate-confirmation (confirmation uint))
  (and
    (>= confirmation MIN_CONFIRMATION)
    (<= confirmation MAX_CONFIRMATION)
  )
)

;; Added validation for fee multiplier
(define-private (validate-fee-multiplier (multiplier uint))
  (and
    (>= multiplier MIN_FEE_MULTIPLIER)
    (<= multiplier MAX_FEE_MULTIPLIER)
  )
)

;; Enhanced validation: Bridge parameters
(define-private (validate-bridge-params
  (amount uint)
  (source-chain uint)
  (destination-chain uint)
  (metadata (string-ascii 300))
)
  (and
    (>= amount MIN_BRIDGE_AMOUNT)
    (<= amount MAX_BRIDGE_AMOUNT)
    (is-chain-active source-chain)
    (is-chain-active destination-chain)
    (not (is-eq source-chain destination-chain))
    (>= (len metadata) u5)
    (<= (len metadata) METADATA_MAX_LEN)
  )
)

;; Public: Initiate bridge transfer
(define-public (initiate-bridge-transfer
  (recipient-address (string-ascii 100))
  (source-chain uint)
  (destination-chain uint)
  (amount uint)
  (metadata (string-ascii 300))
)
  (let (
    (bridge-id (var-get next-bridge-id))
    (bridge-fee (calculate-bridge-fee amount))
  )
    (begin
      (asserts! (not (is-bridge-paused)) ERR_BRIDGE_PAUSED)
      (asserts! (validate-bridge-params amount source-chain destination-chain metadata) ERR_INVALID_AMOUNT)
      (asserts! (> (len recipient-address) u0) ERR_INVALID_ADDRESS)
      
      (map-set bridge-transfers bridge-id {
        sender: tx-sender,
        recipient-address: recipient-address,
        source-chain: source-chain,
        destination-chain: destination-chain,
        amount: amount,
        bridge-fee: bridge-fee,
        metadata: metadata,
        state: BRIDGE_INITIATED,
        created-block: stacks-block-height,
        locked-block: none,
        confirmed-block: none,
        released-block: none,
        cross-chain-tx-hash: none,
        confirmation-count: u0
      })
      
      (var-set next-bridge-id (+ bridge-id u1))
      (var-set total-bridges (+ (var-get total-bridges) u1))
      
      (print {
        action: "initiate-bridge-transfer",
        bridge-id: bridge-id,
        sender: tx-sender,
        recipient-address: recipient-address,
        amount: amount,
        source-chain: source-chain,
        destination-chain: destination-chain
      })
      
      (ok bridge-id)
    )
  )
)

;; Public: Lock bridge funds
(define-public (lock-bridge-funds (bridge-id uint))
  (let (
    (bridge (unwrap! (map-get? bridge-transfers bridge-id) ERR_BRIDGE_NOT_FOUND))
  )
    (begin
      (asserts! (not (is-bridge-paused)) ERR_BRIDGE_PAUSED)
      (asserts! (is-eq tx-sender (get sender bridge)) ERR_UNAUTHORIZED_BRIDGE)
      (asserts! (is-eq (get state bridge) BRIDGE_INITIATED) ERR_BRIDGE_ACTIVE)
      
      (let (
        (total-amount (+ (get amount bridge) (get bridge-fee bridge)))
      )
        (try! (stx-transfer? total-amount tx-sender (as-contract tx-sender)))
        
        (map-set bridge-transfers bridge-id 
          (merge bridge {
            state: BRIDGE_LOCKED,
            locked-block: (some stacks-block-height)
          }))
        
        (var-set total-bridge-volume (+ (var-get total-bridge-volume) (get amount bridge)))
        
        (print {
          action: "lock-bridge-funds",
          bridge-id: bridge-id,
          amount: (get amount bridge)
        })
        
        (ok true)
      )
    )
  )
)

;; Public: Confirm bridge transfer
(define-public (confirm-bridge-transfer (bridge-id uint) (cross-chain-tx-hash (string-ascii 100)))
  (let (
    (bridge (unwrap! (map-get? bridge-transfers bridge-id) ERR_BRIDGE_NOT_FOUND))
  )
    (begin
      (asserts! (not (is-bridge-paused)) ERR_BRIDGE_PAUSED)
      (asserts! (is-eq (get state bridge) BRIDGE_LOCKED) ERR_BRIDGE_INACTIVE)
      
      (map-set bridge-transfers bridge-id 
        (merge bridge {
          state: BRIDGE_CONFIRMED,
          confirmed-block: (some stacks-block-height),
          cross-chain-tx-hash: (some cross-chain-tx-hash),
          confirmation-count: (+ (get confirmation-count bridge) u1)
        }))
      
      (print {
        action: "confirm-bridge-transfer",
        bridge-id: bridge-id,
        cross-chain-tx-hash: cross-chain-tx-hash
      })
      
      (ok true)
    )
  )
)

;; Public: Release bridge funds
(define-public (release-bridge-funds (bridge-id uint))
  (let (
    (bridge (unwrap! (map-get? bridge-transfers bridge-id) ERR_BRIDGE_NOT_FOUND))
  )
    (begin
      (asserts! (not (is-bridge-paused)) ERR_BRIDGE_PAUSED)
      (asserts! (is-eq (get state bridge) BRIDGE_CONFIRMED) ERR_BRIDGE_INACTIVE)
      
      (try! (as-contract (stx-transfer? (get amount bridge) tx-sender (get sender bridge))))
      (try! (as-contract (stx-transfer? (get bridge-fee bridge) tx-sender BRIDGE_ADMIN)))
      (var-set bridge-fees-collected (+ (var-get bridge-fees-collected) (get bridge-fee bridge)))
      
      (map-set bridge-transfers bridge-id 
        (merge bridge {
          state: BRIDGE_RELEASED,
          released-block: (some stacks-block-height)
        }))
      
      (print {
        action: "release-bridge-funds",
        bridge-id: bridge-id,
        released-to: (get sender bridge)
      })
      
      (ok true)
    )
  )
)

;; Fixed register-chain function with proper validation and renamed parameter to avoid conflict
(define-public (register-chain
  (new-chain-id uint)
  (chain-name (string-ascii 50))
  (min-confirmation uint)
  (fee-multiplier uint)
)
  (begin
    (asserts! (is-admin) ERR_ADMIN_ONLY)
    (asserts! (> new-chain-id u0) ERR_INVALID_CHAIN)
    (asserts! (validate-chain-name chain-name) ERR_INVALID_CHAIN_NAME)
    (asserts! (validate-confirmation min-confirmation) ERR_INVALID_CONFIRMATION)
    (asserts! (validate-fee-multiplier fee-multiplier) ERR_INVALID_FEE_MULTIPLIER)
    
    (map-set chain-config new-chain-id {
      chain-name: chain-name,
      is-active: true,
      min-confirmation: min-confirmation,
      fee-multiplier: fee-multiplier,
      liquidity-available: u0
    })
    
    (print {action: "register-chain", chain-id: new-chain-id, chain-name: chain-name})
    (ok true)
  )
)

;; Admin: Pause bridge
(define-public (pause-bridge)
  (begin
    (asserts! (is-admin) ERR_ADMIN_ONLY)
    (var-set bridge-paused true)
    (print {action: "pause-bridge"})
    (ok true)
  )
)

;; Admin: Resume bridge
(define-public (resume-bridge)
  (begin
    (asserts! (is-admin) ERR_ADMIN_ONLY)
    (var-set bridge-paused false)
    (print {action: "resume-bridge"})
    (ok true)
  )
)

;; Read-only: Get bridge transfer
(define-read-only (get-bridge-transfer (bridge-id uint))
  (map-get? bridge-transfers bridge-id)
)

;; Read-only: Get chain config
(define-read-only (get-chain-config (chain-id uint))
  (map-get? chain-config chain-id)
)

;; Read-only: Get bridge stats
(define-read-only (get-bridge-stats)
  {
    total-bridges: (var-get total-bridges),
    total-bridge-volume: (var-get total-bridge-volume),
    bridge-fees: (var-get bridge-fees-collected),
    bridge-liquidity: (var-get bridge-liquidity),
    is-paused: (is-bridge-paused)
  }
)
