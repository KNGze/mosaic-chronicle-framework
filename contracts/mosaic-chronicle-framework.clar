;; mosaic-record-framework

;; Principal validator for contract addresses
(define-private (principal-format-valid (principal-addr principal))
  (not (is-eq principal-addr 'ST000000000000000000002AMW42H))
)

;; Global sequence counter for entry identification
(define-data-var global-sequence-count uint u0)

;; Contract deployer as supreme authority
(define-constant SUPREME_AUTHORITY tx-sender)

;; Primary storage for chronicle entries with composite data
(define-map chronicle-storage
  { sequence-id: uint }
  {
    identifier-text: (string-ascii 64),
    owner-principal: principal,
    magnitude-units: uint,
    creation-block: uint,
    region-code: (string-ascii 32),
    auxiliary-data: (string-ascii 128),
    category-tags: (list 10 (string-ascii 32))
  }
)

;; Access control mapping for observer permissions
(define-map access-control-map
  { sequence-id: uint, watcher-principal: principal }
  { 
    access-granted: bool,
    granted-by: principal,
    grant-block: uint
  }
)

;; Monitoring system for principal interests per entry
(define-map monitor-registry
  { watcher-principal: principal, sequence-id: uint }
  {
    monitor-start-block: uint,
    monitor-update-block: uint
  }
)

;; Failure indicators
(define-constant FAULT_MISSING_ENTRY (err u301))
(define-constant FAULT_ENTRY_COLLISION (err u302))
(define-constant FAULT_IDENTIFIER_MALFORMED (err u303))
(define-constant FAULT_MAGNITUDE_BOUNDS (err u304))
(define-constant FAULT_OWNER_MISMATCH (err u305))
(define-constant FAULT_REGION_FORMAT (err u306))
(define-constant FAULT_ACTION_DENIED (err u307))
(define-constant FAULT_ACCESS_RESTRICTED (err u308))
(define-constant FAULT_VERIFICATION_FAILED (err u309))
(define-constant FAULT_PRINCIPAL_INVALID (err u310))
(define-constant FAULT_MONITOR_EXISTS (err u311))
(define-constant FAULT_MONITOR_MISSING (err u312))

;; Transfers ownership to different principal
(define-public (relocate-ownership (sequence-id uint) (destination-principal principal))
  (let
    (
      (storage-record (unwrap! (map-get? chronicle-storage { sequence-id: sequence-id }) FAULT_MISSING_ENTRY))
    )
    (asserts! (chronicle-entry-present sequence-id) FAULT_MISSING_ENTRY)
    (asserts! (ownership-confirmed sequence-id tx-sender) FAULT_OWNER_MISMATCH)
    (asserts! (not (is-eq destination-principal tx-sender)) FAULT_VERIFICATION_FAILED)
    (asserts! (principal-format-valid destination-principal) FAULT_PRINCIPAL_INVALID)

    (map-set chronicle-storage
      { sequence-id: sequence-id }
      (merge storage-record { owner-principal: destination-principal })
    )

    (map-set access-control-map
      { sequence-id: sequence-id, watcher-principal: destination-principal }
      {
        access-granted: true,
        granted-by: tx-sender,
        grant-block: block-height
      }
    )
    (ok true)
  )
)

;; Administrative ownership override with justification
(define-public (administrative-ownership-override (sequence-id uint) (destination-principal principal) (justification (string-ascii 64)))
  (let
    (
      (storage-record (unwrap! (map-get? chronicle-storage { sequence-id: sequence-id }) FAULT_MISSING_ENTRY))
    )
    (asserts! (is-eq tx-sender SUPREME_AUTHORITY) FAULT_OWNER_MISMATCH)
    (asserts! (chronicle-entry-present sequence-id) FAULT_MISSING_ENTRY)
    (asserts! (principal-format-valid destination-principal) FAULT_PRINCIPAL_INVALID)
    (asserts! (> (len justification) u0) FAULT_IDENTIFIER_MALFORMED)
    (asserts! (< (len justification) u65) FAULT_IDENTIFIER_MALFORMED)
    (asserts! (not (is-eq destination-principal (get owner-principal storage-record))) FAULT_VERIFICATION_FAILED)

    (map-set chronicle-storage
      { sequence-id: sequence-id }
      (merge storage-record { owner-principal: destination-principal })
    )

    (map-set access-control-map
      { sequence-id: sequence-id, watcher-principal: destination-principal }
      {
        access-granted: true,
        granted-by: SUPREME_AUTHORITY,
        grant-block: block-height
      }
    )
    (ok true)
  )
)

;; Authorizes watcher access to chronicle entry
(define-public (authorize-watcher-access (sequence-id uint) (watcher principal))
  (let
    (
      (storage-record (unwrap! (map-get? chronicle-storage { sequence-id: sequence-id }) FAULT_MISSING_ENTRY))
    )
    (asserts! (chronicle-entry-present sequence-id) FAULT_MISSING_ENTRY)
    (asserts! (ownership-confirmed sequence-id tx-sender) FAULT_OWNER_MISMATCH)
    (asserts! (not (is-eq watcher tx-sender)) FAULT_VERIFICATION_FAILED)

    (map-set access-control-map
      { sequence-id: sequence-id, watcher-principal: watcher }
      { 
        access-granted: true,
        granted-by: tx-sender,
        grant-block: block-height
      }
    )
    (ok true)
  )
)

;; Terminates watcher access permissions
(define-public (terminate-watcher-access (sequence-id uint) (watcher principal))
  (let
    (
      (storage-record (unwrap! (map-get? chronicle-storage { sequence-id: sequence-id }) FAULT_MISSING_ENTRY))
      (access-record (unwrap! (map-get? access-control-map { sequence-id: sequence-id, watcher-principal: watcher }) FAULT_OWNER_MISMATCH))
    )
    (asserts! (chronicle-entry-present sequence-id) FAULT_MISSING_ENTRY)
    (asserts! (ownership-confirmed sequence-id tx-sender) FAULT_OWNER_MISMATCH)
    (asserts! (not (is-eq watcher tx-sender)) FAULT_VERIFICATION_FAILED)

    (map-delete access-control-map { sequence-id: sequence-id, watcher-principal: watcher })
    (if (monitoring-status-active sequence-id watcher)
      (map-delete monitor-registry { watcher-principal: watcher, sequence-id: sequence-id })
      true
    )
    (ok true)
  )
)

;; Registers entry in watcher monitoring system
(define-public (register-monitoring-interest (sequence-id uint))
  (let
    (
      (storage-record (unwrap! (map-get? chronicle-storage { sequence-id: sequence-id }) FAULT_MISSING_ENTRY))
    )
    (asserts! (chronicle-entry-present sequence-id) FAULT_MISSING_ENTRY)
    (asserts! (access-permission-valid sequence-id tx-sender) FAULT_ACCESS_RESTRICTED)
    (asserts! (not (monitoring-status-active sequence-id tx-sender)) FAULT_MONITOR_EXISTS)

    (map-insert monitor-registry
      { watcher-principal: tx-sender, sequence-id: sequence-id }
      {
        monitor-start-block: block-height,
        monitor-update-block: block-height
      }
    )
    (ok true)
  )
)

;; Performs comprehensive entry integrity verification
(define-public (perform-integrity-check (sequence-id uint))
  (let
    (
      (storage-record (unwrap! (map-get? chronicle-storage { sequence-id: sequence-id }) FAULT_MISSING_ENTRY))
      (owner-access-record (map-get? access-control-map { sequence-id: sequence-id, watcher-principal: (get owner-principal storage-record) }))
    )
    (asserts! (chronicle-entry-present sequence-id) FAULT_MISSING_ENTRY)
    (asserts! (ownership-confirmed sequence-id tx-sender) FAULT_OWNER_MISMATCH)

    (asserts! (is-some owner-access-record) FAULT_ACCESS_RESTRICTED)
    (asserts! (and (> (len (get identifier-text storage-record)) u0) (< (len (get identifier-text storage-record)) u65)) FAULT_IDENTIFIER_MALFORMED)
    (asserts! (and (> (get magnitude-units storage-record) u0) (< (get magnitude-units storage-record) u1000000000)) FAULT_MAGNITUDE_BOUNDS)
    (asserts! (and (> (len (get region-code storage-record)) u0) (< (len (get region-code storage-record)) u33)) FAULT_REGION_FORMAT)
    (asserts! (and (> (len (get auxiliary-data storage-record)) u0) (< (len (get auxiliary-data storage-record)) u129)) FAULT_IDENTIFIER_MALFORMED)
    (asserts! (category-array-valid (get category-tags storage-record)) FAULT_IDENTIFIER_MALFORMED)

    (ok true)
  )
)


;; Validates individual category tag format requirements
(define-private (category-tag-valid (tag-value (string-ascii 32)))
  (and 
    (> (len tag-value) u0)
    (< (len tag-value) u33)
  )
)

;; Validates complete array of category tags
(define-private (category-array-valid (tag-collection (list 10 (string-ascii 32))))
  (and
    (> (len tag-collection) u0)
    (<= (len tag-collection) u10)
    (is-eq (len (filter category-tag-valid tag-collection)) (len tag-collection))
  )
)

;; Verifies entry presence in chronicle storage
(define-private (chronicle-entry-present (sequence-id uint))
  (is-some (map-get? chronicle-storage { sequence-id: sequence-id }))
)

;; Confirms ownership rights for specified entry
(define-private (ownership-confirmed (sequence-id uint) (principal-addr principal))
  (match (map-get? chronicle-storage { sequence-id: sequence-id })
    storage-record (is-eq (get owner-principal storage-record) principal-addr)
    false
  )
)

;; Validates watcher access permissions
(define-private (access-permission-valid (sequence-id uint) (principal-addr principal))
  (match (map-get? access-control-map { sequence-id: sequence-id, watcher-principal: principal-addr })
    access-record (get access-granted access-record)
    false
  )
)

;; Checks active monitoring status
(define-private (monitoring-status-active (sequence-id uint) (principal-addr principal))
  (is-some (map-get? monitor-registry { watcher-principal: principal-addr, sequence-id: sequence-id }))
)

;; Creates new chronicle entry with full validation
(define-public (establish-chronicle-entry (identifier (string-ascii 64)) (magnitude uint) (region (string-ascii 32)) 
                                    (auxiliary (string-ascii 128)) (categories (list 10 (string-ascii 32))))
  (let
    (
      (next-sequence-id (+ (var-get global-sequence-count) u1))
    )
    (asserts! (> (len identifier) u0) FAULT_IDENTIFIER_MALFORMED)
    (asserts! (< (len identifier) u65) FAULT_IDENTIFIER_MALFORMED)
    (asserts! (> magnitude u0) FAULT_MAGNITUDE_BOUNDS)
    (asserts! (< magnitude u1000000000) FAULT_MAGNITUDE_BOUNDS)
    (asserts! (> (len region) u0) FAULT_REGION_FORMAT)
    (asserts! (< (len region) u33) FAULT_REGION_FORMAT)
    (asserts! (> (len auxiliary) u0) FAULT_IDENTIFIER_MALFORMED)
    (asserts! (< (len auxiliary) u129) FAULT_IDENTIFIER_MALFORMED)
    (asserts! (category-array-valid categories) FAULT_IDENTIFIER_MALFORMED)

    (map-insert chronicle-storage
      { sequence-id: next-sequence-id }
      {
        identifier-text: identifier,
        owner-principal: tx-sender,
        magnitude-units: magnitude,
        creation-block: block-height,
        region-code: region,
        auxiliary-data: auxiliary,
        category-tags: categories
      }
    )

    (map-insert access-control-map
      { sequence-id: next-sequence-id, watcher-principal: tx-sender }
      { 
        access-granted: true,
        granted-by: tx-sender,
        grant-block: block-height
      }
    )
    (var-set global-sequence-count next-sequence-id)
    (ok next-sequence-id)
  )
)

;; Modifies existing chronicle entry attributes
(define-public (modify-chronicle-attributes (sequence-id uint) (identifier (string-ascii 64)) (magnitude uint) 
                                    (region (string-ascii 32)) (auxiliary (string-ascii 128)) 
                                    (categories (list 10 (string-ascii 32))))
  (let
    (
      (storage-record (unwrap! (map-get? chronicle-storage { sequence-id: sequence-id }) FAULT_MISSING_ENTRY))
    )
    (asserts! (chronicle-entry-present sequence-id) FAULT_MISSING_ENTRY)
    (asserts! (is-eq (get owner-principal storage-record) tx-sender) FAULT_OWNER_MISMATCH)
    (asserts! (> (len identifier) u0) FAULT_IDENTIFIER_MALFORMED)
    (asserts! (< (len identifier) u65) FAULT_IDENTIFIER_MALFORMED)
    (asserts! (> magnitude u0) FAULT_MAGNITUDE_BOUNDS)
    (asserts! (< magnitude u1000000000) FAULT_MAGNITUDE_BOUNDS)
    (asserts! (> (len region) u0) FAULT_REGION_FORMAT)
    (asserts! (< (len region) u33) FAULT_REGION_FORMAT)
    (asserts! (> (len auxiliary) u0) FAULT_IDENTIFIER_MALFORMED)
    (asserts! (< (len auxiliary) u129) FAULT_IDENTIFIER_MALFORMED)
    (asserts! (category-array-valid categories) FAULT_IDENTIFIER_MALFORMED)

    (map-set chronicle-storage
      { sequence-id: sequence-id }
      (merge storage-record { 
        identifier-text: identifier, 
        magnitude-units: magnitude, 
        region-code: region, 
        auxiliary-data: auxiliary, 
        category-tags: categories 
      })
    )
    (ok true)
  )
)

;; Executes authentication verification protocol
(define-public (process-authentication-challenge (sequence-id uint) (challenge-token uint) (operation-identifier (string-ascii 32)))
  (let
    (
      (storage-record (unwrap! (map-get? chronicle-storage { sequence-id: sequence-id }) FAULT_MISSING_ENTRY))
      (access-record (unwrap! (map-get? access-control-map { sequence-id: sequence-id, watcher-principal: tx-sender }) FAULT_ACCESS_RESTRICTED))
      (computed-hash (+ sequence-id block-height (get magnitude-units storage-record)))
    )
    (asserts! (chronicle-entry-present sequence-id) FAULT_MISSING_ENTRY)
    (asserts! (access-permission-valid sequence-id tx-sender) FAULT_ACCESS_RESTRICTED)
    (asserts! (> (len operation-identifier) u0) FAULT_IDENTIFIER_MALFORMED)
    (asserts! (< (len operation-identifier) u33) FAULT_IDENTIFIER_MALFORMED)
    (asserts! (> challenge-token u0) FAULT_VERIFICATION_FAILED)

    (asserts! (is-eq (mod computed-hash u1000) (mod challenge-token u1000)) FAULT_VERIFICATION_FAILED)

    (map-set access-control-map
      { sequence-id: sequence-id, watcher-principal: tx-sender }
      (merge access-record { grant-block: block-height })
    )

    (ok computed-hash)
  )
)

;; Generates audit record for chronicle operations
(define-public (generate-audit-record (sequence-id uint) (operation-category (string-ascii 32)) (operation-description (string-ascii 96)))
  (let
    (
      (storage-record (unwrap! (map-get? chronicle-storage { sequence-id: sequence-id }) FAULT_MISSING_ENTRY))
    )
    (asserts! (chronicle-entry-present sequence-id) FAULT_MISSING_ENTRY)
    (asserts! (access-permission-valid sequence-id tx-sender) FAULT_ACCESS_RESTRICTED)
    (asserts! (> (len operation-category) u0) FAULT_IDENTIFIER_MALFORMED)
    (asserts! (< (len operation-category) u33) FAULT_IDENTIFIER_MALFORMED)
    (asserts! (> (len operation-description) u0) FAULT_IDENTIFIER_MALFORMED)
    (asserts! (< (len operation-description) u97) FAULT_IDENTIFIER_MALFORMED)

    (map-set access-control-map
      { sequence-id: sequence-id, watcher-principal: tx-sender }
      { 
        access-granted: true,
        granted-by: tx-sender,
        grant-block: block-height
      }
    )

    (ok block-height)
  )
)

