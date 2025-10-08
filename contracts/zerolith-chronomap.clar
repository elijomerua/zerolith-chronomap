;; zerolith-chronomap - Inspired by "zero" + "monolith" suggesting permanent record storage

(define-constant ERR_ITEM_MISSING (err u301))
(define-constant ERR_ITEM_EXISTS (err u302))
(define-constant ERR_BAD_ID (err u303))
(define-constant ERR_VALUE_BOUNDS (err u304))
(define-constant ERR_NO_AUTH (err u305))
(define-constant ERR_LOCATION_INVALID (err u306))
(define-constant ERR_OP_BLOCKED (err u307))
(define-constant ERR_DENIED (err u308))
(define-constant ERR_BAD_CREDS (err u309))
(define-constant ERR_PRINCIPAL_CHECK (err u310))
(define-constant ERR_ALREADY_MONITORED (err u311))
(define-constant ERR_NOT_MONITORED (err u312))

(define-constant PROTOCOL_ARCHITECT tx-sender)

(define-data-var total-archive-entries uint u0)

(define-map archive-repository
  { entry-code: uint }
  {
    entry-label: (string-ascii 64),
    custodian-address: principal,
    mass-in-grams: uint,
    recorded-at-height: uint,
    location-zone: (string-ascii 32),
    technical-descriptor: (string-ascii 128),
    classification-tags: (list 10 (string-ascii 32))
  }
)

(define-map custodian-monitoring-index
  { monitor-principal: principal, entry-code: uint }
  {
    monitor-established: uint,
    monitor-updated: uint
  }
)

(define-map entry-authorization-table
  { entry-code: uint, requester-principal: principal }
  {
    authorized-flag: bool,
    authorized-by-principal: principal,
    authorized-at-height: uint
  }
)

(define-private (does-entry-exist (code uint))
  (is-some (map-get? archive-repository { entry-code: code }))
)

(define-private (is-custodian-match (code uint) (addr principal))
  (match (map-get? archive-repository { entry-code: code })
    record (is-eq (get custodian-address record) addr)
    false
  )
)

(define-private (is-valid-address (addr principal))
  (not (is-eq addr 'ST000000000000000000002AMW42H))
)

(define-private (has-authorization (code uint) (addr principal))
  (match (map-get? entry-authorization-table { entry-code: code, requester-principal: addr })
    auth-entry (get authorized-flag auth-entry)
    false
  )
)

(define-private (is-being-monitored (code uint) (addr principal))
  (is-some (map-get? custodian-monitoring-index { monitor-principal: addr, entry-code: code }))
)

(define-private (get-entry-mass (code uint))
  (default-to u0 
    (get mass-in-grams 
      (map-get? archive-repository { entry-code: code })
    )
  )
)

(define-private (check-tag-validity (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

(define-private (check-all-tags (tag-collection (list 10 (string-ascii 32))))
  (and
    (> (len tag-collection) u0)
    (<= (len tag-collection) u10)
    (is-eq (len (filter check-tag-validity tag-collection)) (len tag-collection))
  )
)

(define-read-only (check-monitoring-state (code uint))
  (ok (is-being-monitored code tx-sender))
)

(define-read-only (check-authorization-state (code uint) (addr principal))
  (ok (has-authorization code addr))
)

(define-public (create-archive-entry (label (string-ascii 64)) (mass uint) (zone (string-ascii 32)) 
                                     (descriptor (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (new-code (+ (var-get total-archive-entries) u1))
    )
    (asserts! (> (len label) u0) ERR_BAD_ID)
    (asserts! (< (len label) u65) ERR_BAD_ID)
    (asserts! (> mass u0) ERR_VALUE_BOUNDS)
    (asserts! (< mass u1000000000) ERR_VALUE_BOUNDS)
    (asserts! (> (len zone) u0) ERR_LOCATION_INVALID)
    (asserts! (< (len zone) u33) ERR_LOCATION_INVALID)
    (asserts! (> (len descriptor) u0) ERR_BAD_ID)
    (asserts! (< (len descriptor) u129) ERR_BAD_ID)
    (asserts! (check-all-tags tags) ERR_BAD_ID)

    (map-insert archive-repository
      { entry-code: new-code }
      {
        entry-label: label,
        custodian-address: tx-sender,
        mass-in-grams: mass,
        recorded-at-height: block-height,
        location-zone: zone,
        technical-descriptor: descriptor,
        classification-tags: tags
      }
    )

    (map-insert entry-authorization-table
      { entry-code: new-code, requester-principal: tx-sender }
      { 
        authorized-flag: true,
        authorized-by-principal: tx-sender,
        authorized-at-height: block-height
      }
    )

    (var-set total-archive-entries new-code)
    (ok new-code)
  )
)

(define-public (modify-archive-entry (code uint) (new-label (string-ascii 64)) (new-mass uint) 
                                     (new-zone (string-ascii 32)) (new-descriptor (string-ascii 128)) 
                                     (new-tags (list 10 (string-ascii 32))))
  (let
    (
      (existing-entry (unwrap! (map-get? archive-repository { entry-code: code }) ERR_ITEM_MISSING))
    )
    (asserts! (does-entry-exist code) ERR_ITEM_MISSING)
    (asserts! (is-eq (get custodian-address existing-entry) tx-sender) ERR_NO_AUTH)
    (asserts! (> (len new-label) u0) ERR_BAD_ID)
    (asserts! (< (len new-label) u65) ERR_BAD_ID)
    (asserts! (> new-mass u0) ERR_VALUE_BOUNDS)
    (asserts! (< new-mass u1000000000) ERR_VALUE_BOUNDS)
    (asserts! (> (len new-zone) u0) ERR_LOCATION_INVALID)
    (asserts! (< (len new-zone) u33) ERR_LOCATION_INVALID)
    (asserts! (> (len new-descriptor) u0) ERR_BAD_ID)
    (asserts! (< (len new-descriptor) u129) ERR_BAD_ID)
    (asserts! (check-all-tags new-tags) ERR_BAD_ID)

    (map-set archive-repository
      { entry-code: code }
      (merge existing-entry { 
        entry-label: new-label, 
        mass-in-grams: new-mass, 
        location-zone: new-zone, 
        technical-descriptor: new-descriptor, 
        classification-tags: new-tags 
      })
    )
    (ok true)
  )
)

(define-public (enable-monitoring (code uint))
  (let
    (
      (existing-entry (unwrap! (map-get? archive-repository { entry-code: code }) ERR_ITEM_MISSING))
    )
    (asserts! (does-entry-exist code) ERR_ITEM_MISSING)
    (asserts! (has-authorization code tx-sender) ERR_DENIED)
    (asserts! (not (is-being-monitored code tx-sender)) ERR_ALREADY_MONITORED)

    (map-insert custodian-monitoring-index
      { monitor-principal: tx-sender, entry-code: code }
      {
        monitor-established: block-height,
        monitor-updated: block-height
      }
    )
    (ok true)
  )
)

(define-public (disable-monitoring (code uint))
  (let
    (
      (existing-entry (unwrap! (map-get? archive-repository { entry-code: code }) ERR_ITEM_MISSING))
    )
    (asserts! (does-entry-exist code) ERR_ITEM_MISSING)
    (asserts! (is-being-monitored code tx-sender) ERR_NOT_MONITORED)

    (map-delete custodian-monitoring-index { monitor-principal: tx-sender, entry-code: code })
    (ok true)
  )
)

(define-public (authorize-principal (code uint) (target-principal principal))
  (let
    (
      (existing-entry (unwrap! (map-get? archive-repository { entry-code: code }) ERR_ITEM_MISSING))
    )
    (asserts! (does-entry-exist code) ERR_ITEM_MISSING)
    (asserts! (is-custodian-match code tx-sender) ERR_NO_AUTH)
    (asserts! (not (is-eq target-principal tx-sender)) ERR_BAD_CREDS)

    (map-set entry-authorization-table
      { entry-code: code, requester-principal: target-principal }
      { 
        authorized-flag: true,
        authorized-by-principal: tx-sender,
        authorized-at-height: block-height
      }
    )
    (ok true)
  )
)

(define-public (revoke-principal (code uint) (target-principal principal))
  (let
    (
      (existing-entry (unwrap! (map-get? archive-repository { entry-code: code }) ERR_ITEM_MISSING))
      (auth-entry (unwrap! (map-get? entry-authorization-table { entry-code: code, requester-principal: target-principal }) ERR_NO_AUTH))
    )
    (asserts! (does-entry-exist code) ERR_ITEM_MISSING)
    (asserts! (is-custodian-match code tx-sender) ERR_NO_AUTH)
    (asserts! (not (is-eq target-principal tx-sender)) ERR_BAD_CREDS)

    (map-delete entry-authorization-table { entry-code: code, requester-principal: target-principal })

    (if (is-being-monitored code target-principal)
      (map-delete custodian-monitoring-index { monitor-principal: target-principal, entry-code: code })
      true
    )
    (ok true)
  )
)

(define-public (reassign-custodian (code uint) (new-custodian principal))
  (let
    (
      (existing-entry (unwrap! (map-get? archive-repository { entry-code: code }) ERR_ITEM_MISSING))
    )
    (asserts! (does-entry-exist code) ERR_ITEM_MISSING)
    (asserts! (is-custodian-match code tx-sender) ERR_NO_AUTH)
    (asserts! (not (is-eq new-custodian tx-sender)) ERR_BAD_CREDS)
    (asserts! (is-valid-address new-custodian) ERR_PRINCIPAL_CHECK)

    (map-set archive-repository
      { entry-code: code }
      (merge existing-entry { custodian-address: new-custodian })
    )

    (map-set entry-authorization-table
      { entry-code: code, requester-principal: new-custodian }
      {
        authorized-flag: true,
        authorized-by-principal: tx-sender,
        authorized-at-height: block-height
      }
    )
    (ok true)
  )
)

(define-public (remove-archive-entry (code uint))
  (let
    (
      (existing-entry (unwrap! (map-get? archive-repository { entry-code: code }) ERR_ITEM_MISSING))
    )
    (asserts! (does-entry-exist code) ERR_ITEM_MISSING)
    (asserts! (is-eq (get custodian-address existing-entry) tx-sender) ERR_NO_AUTH)

    (map-delete archive-repository { entry-code: code })
    (ok true)
  )
)

(define-public (perform-layered-check (code uint) (verification-code uint) (operation-label (string-ascii 32)))
  (let
    (
      (existing-entry (unwrap! (map-get? archive-repository { entry-code: code }) ERR_ITEM_MISSING))
      (auth-entry (unwrap! (map-get? entry-authorization-table { entry-code: code, requester-principal: tx-sender }) ERR_DENIED))
      (computed-hash (+ code block-height (get mass-in-grams existing-entry)))
    )
    (asserts! (does-entry-exist code) ERR_ITEM_MISSING)
    (asserts! (has-authorization code tx-sender) ERR_DENIED)
    (asserts! (> (len operation-label) u0) ERR_BAD_ID)
    (asserts! (< (len operation-label) u33) ERR_BAD_ID)
    (asserts! (> verification-code u0) ERR_BAD_CREDS)

    (asserts! (is-eq (mod computed-hash u1000) (mod verification-code u1000)) ERR_BAD_CREDS)

    (map-set entry-authorization-table
      { entry-code: code, requester-principal: tx-sender }
      (merge auth-entry { authorized-at-height: block-height })
    )

    (ok computed-hash)
  )
)

(define-public (log-interaction (code uint) (interaction-label (string-ascii 32)) (documentation (string-ascii 96)))
  (let
    (
      (existing-entry (unwrap! (map-get? archive-repository { entry-code: code }) ERR_ITEM_MISSING))
    )
    (asserts! (does-entry-exist code) ERR_ITEM_MISSING)
    (asserts! (has-authorization code tx-sender) ERR_DENIED)
    (asserts! (> (len interaction-label) u0) ERR_BAD_ID)
    (asserts! (< (len interaction-label) u33) ERR_BAD_ID)
    (asserts! (> (len documentation) u0) ERR_BAD_ID)
    (asserts! (< (len documentation) u97) ERR_BAD_ID)

    (map-set entry-authorization-table
      { entry-code: code, requester-principal: tx-sender }
      { 
        authorized-flag: true,
        authorized-by-principal: tx-sender,
        authorized-at-height: block-height
      }
    )

    (ok block-height)
  )
)

(define-public (validate-entry-integrity (code uint))
  (let
    (
      (existing-entry (unwrap! (map-get? archive-repository { entry-code: code }) ERR_ITEM_MISSING))
      (custodian-auth (map-get? entry-authorization-table { entry-code: code, requester-principal: (get custodian-address existing-entry) }))
    )
    (asserts! (does-entry-exist code) ERR_ITEM_MISSING)
    (asserts! (is-custodian-match code tx-sender) ERR_NO_AUTH)

    (asserts! (is-some custodian-auth) ERR_DENIED)
    (asserts! (and (> (len (get entry-label existing-entry)) u0) (< (len (get entry-label existing-entry)) u65)) ERR_BAD_ID)
    (asserts! (and (> (get mass-in-grams existing-entry) u0) (< (get mass-in-grams existing-entry) u1000000000)) ERR_VALUE_BOUNDS)
    (asserts! (and (> (len (get location-zone existing-entry)) u0) (< (len (get location-zone existing-entry)) u33)) ERR_LOCATION_INVALID)
    (asserts! (and (> (len (get technical-descriptor existing-entry)) u0) (< (len (get technical-descriptor existing-entry)) u129)) ERR_BAD_ID)
    (asserts! (check-all-tags (get classification-tags existing-entry)) ERR_BAD_ID)

    (ok true)
  )
)

(define-public (emergency-custodian-override (code uint) (override-custodian principal) (justification (string-ascii 64)))
  (let
    (
      (existing-entry (unwrap! (map-get? archive-repository { entry-code: code }) ERR_ITEM_MISSING))
    )
    (asserts! (is-eq tx-sender PROTOCOL_ARCHITECT) ERR_NO_AUTH)
    (asserts! (does-entry-exist code) ERR_ITEM_MISSING)
    (asserts! (is-valid-address override-custodian) ERR_PRINCIPAL_CHECK)
    (asserts! (> (len justification) u0) ERR_BAD_ID)
    (asserts! (< (len justification) u65) ERR_BAD_ID)
    (asserts! (not (is-eq override-custodian (get custodian-address existing-entry))) ERR_BAD_CREDS)

    (map-set archive-repository
      { entry-code: code }
      (merge existing-entry { custodian-address: override-custodian })
    )

    (map-set entry-authorization-table
      { entry-code: code, requester-principal: override-custodian }
      {
        authorized-flag: true,
        authorized-by-principal: PROTOCOL_ARCHITECT,
        authorized-at-height: block-height
      }
    )
    (ok true)
  )
)

(define-public (reset-all-authorizations (code uint))
  (let
    (
      (existing-entry (unwrap! (map-get? archive-repository { entry-code: code }) ERR_ITEM_MISSING))
    )
    (asserts! (does-entry-exist code) ERR_ITEM_MISSING)
    (asserts! (is-custodian-match code tx-sender) ERR_NO_AUTH)

    (map-set entry-authorization-table
      { entry-code: code, requester-principal: tx-sender }
      { 
        authorized-flag: true,
        authorized-by-principal: tx-sender,
        authorized-at-height: block-height
      }
    )
    (ok true)
  )
)

