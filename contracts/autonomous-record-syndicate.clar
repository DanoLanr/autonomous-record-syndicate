;; Autonomous Record Syndicate

(define-constant STATUS_PRIVILEGE_REQUIRED (err u400))
(define-constant STATUS_RESOURCE_MISSING (err u401))
(define-constant STATUS_CONFLICTING_RESOURCE (err u402))
(define-constant STATUS_BOUNDARY_VIOLATION (err u403))
(define-constant STATUS_CONSTRAINT_FAILED (err u404))
(define-constant STATUS_FORBIDDEN_ACTION (err u405))
(define-constant STATUS_AUTHENTICATION_FAILURE (err u406))
(define-constant STATUS_TAXONOMY_ERROR (err u407))
(define-constant STATUS_AUTHORIZATION_INSUFFICIENT (err u408))

(define-data-var asset-counter uint u0)
(define-data-var governance-counter uint u0)

(define-map registry-entries
  { entry-id: uint }
  {
    title-string: (string-ascii 64),
    controller-address: principal,
    data-size: uint,
    creation-block: uint,
    detail-string: (string-ascii 128),
    category-tags: (list 10 (string-ascii 32))
  }
)

(define-constant root-authority tx-sender)

(define-map access-control-list
  { entry-id: uint, accessor-address: principal }
  { granted-access: bool }
)

(define-map time-bound-access
  { entry-id: uint, accessor-address: principal }
  {
    granted-access: bool,
    expires-at-block: uint,
    access-level: uint
  }
)

(define-map integrity-checkpoints
  { entry-id: uint, checkpoint-num: uint }
  {
    hash-value: (buff 32),
    validator-address: principal,
    validated-at-block: uint,
    status-tag: (string-ascii 16)
  }
)

(define-map checkpoint-counter
  { entry-id: uint }
  { total-checkpoints: uint }
)

(define-map usage-metrics
  { entry-id: uint, user-address: principal }
  {
    total-accesses: uint,
    first-access-block: uint,
    last-access-block: uint,
    rapid-access-count: uint,
    max-burst-rate: uint
  }
)

(define-map account-restrictions
  { user-address: principal }
  {
    is-restricted: bool,
    reason-text: (string-ascii 64),
    restricted-at-block: uint
  }
)

(define-map governance-registry
  { governance-id: uint }
  {
    affected-entry: uint,
    proposer-address: principal,
    action-type: (string-ascii 32),
    target-address: (optional principal),
    required-approvals: uint,
    current-approvals: uint,
    deadline-block: uint,
    is-executed: bool
  }
)

(define-map approval-records
  { governance-id: uint, approver-address: principal }
  { has-approved: bool }
)

(define-map audit-trail
  { entry-id: uint, event-num: uint }
  {
    actor-address: principal,
    action-label: (string-ascii 32),
    timestamp-block: uint,
    metadata-text: (string-ascii 64)
  }
)

(define-map event-counter
  { entry-id: uint }
  { total-events: uint }
)

(define-private (validate-tag (single-tag (string-ascii 32)))
  (and 
    (> (len single-tag) u0)
    (< (len single-tag) u33)
  )
)

(define-private (validate-tag-collection (tag-list (list 10 (string-ascii 32))))
  (and
    (> (len tag-list) u0)
    (<= (len tag-list) u10)
    (is-eq (len (filter validate-tag tag-list)) (len tag-list))
  )
)

(define-private (entry-exists (entry-id uint))
  (is-some (map-get? registry-entries { entry-id: entry-id }))
)

(define-private (is-controller (entry-id uint) (controller-address principal))
  (match (map-get? registry-entries { entry-id: entry-id })
    entry-data (is-eq (get controller-address entry-data) controller-address)
    false
  )
)

(define-private (get-data-size (entry-id uint))
  (default-to u0
    (get data-size
      (map-get? registry-entries { entry-id: entry-id })
    )
  )
)

(define-public (create-registry-entry 
  (title-string (string-ascii 64))
  (data-size uint)
  (detail-string (string-ascii 128))
  (category-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (entry-id (+ (var-get asset-counter) u1))
    )
    (asserts! (> (len title-string) u0) STATUS_BOUNDARY_VIOLATION)
    (asserts! (< (len title-string) u65) STATUS_BOUNDARY_VIOLATION)
    (asserts! (> data-size u0) STATUS_CONSTRAINT_FAILED)
    (asserts! (< data-size u1000000000) STATUS_CONSTRAINT_FAILED)
    (asserts! (> (len detail-string) u0) STATUS_BOUNDARY_VIOLATION)
    (asserts! (< (len detail-string) u129) STATUS_BOUNDARY_VIOLATION)
    (asserts! (validate-tag-collection category-tags) STATUS_TAXONOMY_ERROR)

    (map-insert registry-entries
      { entry-id: entry-id }
      {
        title-string: title-string,
        controller-address: tx-sender,
        data-size: data-size,
        creation-block: block-height,
        detail-string: detail-string,
        category-tags: category-tags
      }
    )

    (map-insert access-control-list
      { entry-id: entry-id, accessor-address: tx-sender }
      { granted-access: true }
    )

    (var-set asset-counter entry-id)
    (ok entry-id)
  )
)

(define-public (transfer-control (entry-id uint) (new-controller principal))
  (let
    (
      (entry-data (unwrap! (map-get? registry-entries { entry-id: entry-id }) STATUS_RESOURCE_MISSING))
    )
    (asserts! (entry-exists entry-id) STATUS_RESOURCE_MISSING)
    (asserts! (is-eq (get controller-address entry-data) tx-sender) STATUS_FORBIDDEN_ACTION)

    (map-set registry-entries
      { entry-id: entry-id }
      (merge entry-data { controller-address: new-controller })
    )
    (ok true)
  )
)

(define-public (modify-entry-details 
  (entry-id uint)
  (new-title (string-ascii 64))
  (new-size uint)
  (new-details (string-ascii 128))
  (new-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (entry-data (unwrap! (map-get? registry-entries { entry-id: entry-id }) STATUS_RESOURCE_MISSING))
    )
    (asserts! (entry-exists entry-id) STATUS_RESOURCE_MISSING)
    (asserts! (is-eq (get controller-address entry-data) tx-sender) STATUS_FORBIDDEN_ACTION)
    (asserts! (> (len new-title) u0) STATUS_BOUNDARY_VIOLATION)
    (asserts! (< (len new-title) u65) STATUS_BOUNDARY_VIOLATION)
    (asserts! (> new-size u0) STATUS_CONSTRAINT_FAILED)
    (asserts! (< new-size u1000000000) STATUS_CONSTRAINT_FAILED)
    (asserts! (> (len new-details) u0) STATUS_BOUNDARY_VIOLATION)
    (asserts! (< (len new-details) u129) STATUS_BOUNDARY_VIOLATION)
    (asserts! (validate-tag-collection new-tags) STATUS_TAXONOMY_ERROR)

    (map-set registry-entries
      { entry-id: entry-id }
      (merge entry-data { 
        title-string: new-title, 
        data-size: new-size, 
        detail-string: new-details, 
        category-tags: new-tags 
      })
    )
    (ok true)
  )
)

(define-public (record-integrity-checkpoint 
  (entry-id uint) 
  (hash-value (buff 32)) 
  (note-text (string-ascii 64))
)
  (let
    (
      (entry-data (unwrap! (map-get? registry-entries { entry-id: entry-id }) STATUS_RESOURCE_MISSING))
      (current-count (default-to u0 (get total-checkpoints (map-get? checkpoint-counter { entry-id: entry-id }))))
      (checkpoint-num (+ current-count u1))
      (has-permission (is-some (map-get? access-control-list { entry-id: entry-id, accessor-address: tx-sender })))
      (is-owner (is-eq (get controller-address entry-data) tx-sender))
    )
    (asserts! (entry-exists entry-id) STATUS_RESOURCE_MISSING)
    (asserts! (or has-permission is-owner) STATUS_FORBIDDEN_ACTION)
    (asserts! (is-eq (len hash-value) u32) STATUS_CONSTRAINT_FAILED)
    (asserts! (> (len note-text) u0) STATUS_BOUNDARY_VIOLATION)
    (asserts! (< (len note-text) u65) STATUS_BOUNDARY_VIOLATION)

    (map-set integrity-checkpoints
      { entry-id: entry-id, checkpoint-num: checkpoint-num }
      {
        hash-value: hash-value,
        validator-address: tx-sender,
        validated-at-block: block-height,
        status-tag: "VERIFIED"
      }
    )

    (map-set checkpoint-counter
      { entry-id: entry-id }
      { total-checkpoints: checkpoint-num }
    )
    (ok checkpoint-num)
  )
)

(define-public (track-usage-event (entry-id uint) (event-type (string-ascii 32)))
  (let
    (
      (entry-data (unwrap! (map-get? registry-entries { entry-id: entry-id }) STATUS_RESOURCE_MISSING))
      (current-metrics (default-to 
        { total-accesses: u0, first-access-block: block-height, last-access-block: block-height, rapid-access-count: u0, max-burst-rate: u0 }
        (map-get? usage-metrics { entry-id: entry-id, user-address: tx-sender })
      ))
      (block-gap (- block-height (get last-access-block current-metrics)))
      (is-rapid (< block-gap u10))
      (new-rapid-count (if is-rapid (+ (get rapid-access-count current-metrics) u1) u1))
    )
    (asserts! (entry-exists entry-id) STATUS_RESOURCE_MISSING)
    (asserts! (> (len event-type) u0) STATUS_BOUNDARY_VIOLATION)
    (asserts! (< (len event-type) u33) STATUS_BOUNDARY_VIOLATION)

    (asserts! (not (default-to false (get is-restricted (map-get? account-restrictions { user-address: tx-sender })))) STATUS_FORBIDDEN_ACTION)

    (map-set usage-metrics
      { entry-id: entry-id, user-address: tx-sender }
      {
        total-accesses: (+ (get total-accesses current-metrics) u1),
        first-access-block: (get first-access-block current-metrics),
        last-access-block: block-height,
        rapid-access-count: new-rapid-count,
        max-burst-rate: (if (> new-rapid-count (get max-burst-rate current-metrics)) 
                             new-rapid-count 
                             (get max-burst-rate current-metrics))
      }
    )

    (if (> new-rapid-count u50)
      (map-set account-restrictions
        { user-address: tx-sender }
        {
          is-restricted: true,
          reason-text: "Suspicious access pattern detected",
          restricted-at-block: block-height
        }
      )
      true
    )

    (ok (+ (get total-accesses current-metrics) u1))
  )
)

(define-public (propose-governance-action 
  (affected-entry uint) 
  (action-type (string-ascii 32)) 
  (target-address (optional principal)) 
  (required-approvals uint)
)
  (let
    (
      (entry-data (unwrap! (map-get? registry-entries { entry-id: affected-entry }) STATUS_RESOURCE_MISSING))
      (governance-id (+ (var-get governance-counter) u1))
      (deadline-block (+ block-height u1440))
    )
    (asserts! (entry-exists affected-entry) STATUS_RESOURCE_MISSING)
    (asserts! (is-eq (get controller-address entry-data) tx-sender) STATUS_FORBIDDEN_ACTION)
    (asserts! (> (len action-type) u0) STATUS_BOUNDARY_VIOLATION)
    (asserts! (< (len action-type) u33) STATUS_BOUNDARY_VIOLATION)
    (asserts! (>= required-approvals u2) STATUS_CONSTRAINT_FAILED)
    (asserts! (<= required-approvals u10) STATUS_CONSTRAINT_FAILED)

    (map-set approval-records
      { governance-id: governance-id, approver-address: tx-sender }
      { has-approved: true }
    )

    (var-set governance-counter governance-id)
    (ok governance-id)
  )
)

(define-public (grant-time-limited-access 
  (entry-id uint) 
  (recipient-address principal) 
  (block-duration uint) 
  (access-level uint)
)
  (let
    (
      (entry-data (unwrap! (map-get? registry-entries { entry-id: entry-id }) STATUS_RESOURCE_MISSING))
      (expires-at-block (+ block-height block-duration))
    )
    (asserts! (entry-exists entry-id) STATUS_RESOURCE_MISSING)
    (asserts! (is-eq (get controller-address entry-data) tx-sender) STATUS_FORBIDDEN_ACTION)
    (asserts! (> block-duration u0) STATUS_CONSTRAINT_FAILED)
    (asserts! (<= block-duration u1000000) STATUS_CONSTRAINT_FAILED)
    (asserts! (>= access-level u1) STATUS_CONSTRAINT_FAILED)
    (asserts! (<= access-level u5) STATUS_CONSTRAINT_FAILED)
    (ok expires-at-block)
  )
)

(define-public (log-audit-event 
  (entry-id uint) 
  (action-label (string-ascii 32)) 
  (metadata-text (string-ascii 64))
)
  (let
    (
      (entry-data (unwrap! (map-get? registry-entries { entry-id: entry-id }) STATUS_RESOURCE_MISSING))
      (current-count (default-to u0 (get total-events (map-get? event-counter { entry-id: entry-id }))))
      (event-num (+ current-count u1))
    )
    (asserts! (entry-exists entry-id) STATUS_RESOURCE_MISSING)
    (asserts! (> (len action-label) u0) STATUS_BOUNDARY_VIOLATION)
    (asserts! (< (len action-label) u33) STATUS_BOUNDARY_VIOLATION)
    (asserts! (> (len metadata-text) u0) STATUS_BOUNDARY_VIOLATION)
    (asserts! (< (len metadata-text) u65) STATUS_BOUNDARY_VIOLATION)

    (map-set audit-trail
      { entry-id: entry-id, event-num: event-num }
      {
        actor-address: tx-sender,
        action-label: action-label,
        timestamp-block: block-height,
        metadata-text: metadata-text
      }
    )

    (map-set event-counter
      { entry-id: entry-id }
      { total-events: event-num }
    )

    (ok event-num)
  )
)

(define-private (grant-single-permission (recipient-address principal) (entry-id uint))
  (begin
    (map-set access-control-list
      { entry-id: entry-id, accessor-address: recipient-address }
      { granted-access: true }
    )
    entry-id
  )
)

(define-public (bulk-grant-permissions (entry-id uint) (recipient-list (list 20 principal)))
  (let
    (
      (entry-data (unwrap! (map-get? registry-entries { entry-id: entry-id }) STATUS_RESOURCE_MISSING))
    )
    (asserts! (entry-exists entry-id) STATUS_RESOURCE_MISSING)
    (asserts! (is-eq (get controller-address entry-data) tx-sender) STATUS_FORBIDDEN_ACTION)
    (asserts! (> (len recipient-list) u0) STATUS_CONSTRAINT_FAILED)
    (asserts! (<= (len recipient-list) u20) STATUS_CONSTRAINT_FAILED)

    (fold grant-single-permission recipient-list entry-id)
    (ok (len recipient-list))
  )
)

