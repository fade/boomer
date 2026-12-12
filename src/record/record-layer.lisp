;;; record-layer.lisp --- TLS 1.3 Record Layer Protocol
;;;
;;; SPDX-License-Identifier: MIT
;;;
;;; Copyright (C) 2026 Anthony Green <green@moxielogic.com>
;;;
;;; Implements the TLS 1.3 record layer (RFC 8446 Section 5).

(in-package #:boomer)

;;;; TLS Record Structure
;;;
;;; Plaintext record (before encryption):
;;;   struct {
;;;     ContentType type;
;;;     ProtocolVersion legacy_record_version = 0x0303;  /* TLS 1.2 */
;;;     uint16 length;
;;;     opaque fragment[TLSPlaintext.length];
;;;   } TLSPlaintext;
;;;
;;; Ciphertext record (after encryption, TLS 1.3):
;;;   struct {
;;;     ContentType opaque_type = application_data; /* 23 */
;;;     ProtocolVersion legacy_record_version = 0x0303;
;;;     uint16 length;
;;;     opaque encrypted_record[TLSCiphertext.length];
;;;   } TLSCiphertext;

(defstruct tls-record
  "A TLS record."
  (content-type 0 :type octet)
  (version +tls-1.2+ :type fixnum)
  (fragment nil :type (or null octet-vector)))

;;;; Record Layer I/O

(defun read-exact-bytes (stream buffer count &optional request-context)
  "Read exactly COUNT bytes from STREAM into BUFFER.
   Loops until all bytes are read or EOF is reached.
   Returns the number of bytes actually read (may be less than COUNT at EOF).
   If REQUEST-CONTEXT is provided, checks for deadline/cancellation before each read."
  (let ((total-read 0))
    (loop while (< total-read count)
          do (check-tls-context)
             (let ((bytes-read (read-sequence buffer stream
                                              :start total-read
                                              :end count)))
               (when (= bytes-read total-read)
                 ;; No progress - EOF reached
                 (return total-read))
               (setf total-read bytes-read)))
    total-read))

(defun read-tls-record (stream &optional request-context)
  "Read a TLS record from STREAM.
   Returns a TLS-RECORD structure or signals an error.
   Uses a stack-allocated 5-byte header and a pool-allocated read buffer
   to avoid per-record heap allocation.  The read buffer is recycled via
   the enclosing WITH-BUFFER-CONTEXT; the returned fragment is an
   exact-sized copy safe for use beyond the context scope.
   Properly handles short reads from the underlying stream.
   Validates legacy_record_version per RFC 8446 Section 5.1.
   If REQUEST-CONTEXT is provided, checks for deadline/cancellation during reads."
  (let ((header (make-array 5 :element-type '(unsigned-byte 8) :initial-element 0)))
    (declare (type (simple-array (unsigned-byte 8) (5)) header)
             (dynamic-extent header))
    ;; Read 5-byte header (loop until complete or EOF)
    (let ((bytes-read (read-exact-bytes stream header 5 request-context)))
      (declare (type fixnum bytes-read))
      (when (zerop bytes-read)
        (error 'tls-connection-closed :clean nil))
      (when (< bytes-read 5)
        (error 'tls-incomplete-record-error
               :message (format nil "Incomplete record header: expected 5 bytes, got ~D"
                                bytes-read)
               :part :header
               :expected 5
               :received bytes-read)))
    ;; Parse header
    (let* ((content-type (aref header 0))
           (version (decode-uint16 header 1))
           (length (decode-uint16 header 3)))
      (declare (type fixnum content-type version length))
      ;; Validate content type - must be a valid TLS content type (20-24)
      ;; This quickly rejects SSLv2 records which have high-bit-set bytes
      ;; in position 0, preventing us from waiting forever for invalid lengths.
      (unless (and (>= content-type +content-type-change-cipher-spec+)  ; 20
                   (<= content-type 24))  ; heartbeat is 24
        (error 'tls-decode-error
               :message (format nil ":WRONG_VERSION_NUMBER: Invalid content type ~D (not a valid TLS record)"
                                content-type)))
      ;; RFC 8446 Section 5.1: legacy_record_version SHOULD be 0x0303 for
      ;; all TLS 1.3 records, but implementations MUST NOT check this field.
      ;; Accept any record version for maximum compatibility.
      ;; Validate length
      (when (> length +max-record-size-with-padding+)
        (error 'tls-record-overflow :size length))
      ;; Read into a pool-allocated buffer (tier-sized, recycled by context
      ;; exit), then copy exact LENGTH bytes into the returned fragment.
      ;; The pool buffer avoids per-record GC pressure on the read path.
      (let ((read-buffer (if *buffer-context*
                             (buffer-pool-allocate *buffer-pool* length)
                             (make-octet-vector length))))
        (let ((bytes-read (read-exact-bytes stream read-buffer length request-context)))
          (declare (type fixnum bytes-read))
          (when (< bytes-read length)
            (error 'tls-incomplete-record-error
                   :message (format nil "Incomplete record fragment: expected ~D bytes, got ~D"
                                    length bytes-read)
                   :part :fragment
                   :expected length
                   :received bytes-read)))
        ;; Copy exact-size fragment from pool buffer.  The pool buffer
        ;; stays on the context list and is recycled on scope exit.
        (let ((fragment (make-octet-vector length)))
          (replace fragment read-buffer :end2 length)
          (make-tls-record :content-type content-type
                           :version version
                           :fragment fragment))))))

(defun write-tls-record (stream record)
  "Write a TLS record to STREAM.  Uses stack-allocated 5-byte header
   instead of heap-allocating via make-octet-vector."
  (let* ((fragment (tls-record-fragment record))
         (length (length fragment))
         (header (make-array 5 :element-type '(unsigned-byte 8) :initial-element 0)))
    (declare (type (simple-array (unsigned-byte 8) (5)) header)
             (type fixnum length)
             (dynamic-extent header))
    ;; Validate length
    (when (> length +max-record-size-with-padding+)
      (error 'tls-record-overflow :size length))
    ;; Build header
    (setf (aref header 0) (tls-record-content-type record))
    (setf (aref header 1) (ldb (byte 8 8) (tls-record-version record)))
    (setf (aref header 2) (ldb (byte 8 0) (tls-record-version record)))
    (setf (aref header 3) (ldb (byte 8 8) length))
    (setf (aref header 4) (ldb (byte 8 0) length))
    ;; Write header and fragment
    (write-sequence header stream)
    (write-sequence fragment stream)
    (force-output stream)))

(defun make-plaintext-record (content-type data)
  "Create a plaintext TLS record."
  (make-tls-record :content-type content-type
                   :version +tls-1.2+
                   :fragment data))

;;;; Record Encryption/Decryption

(defconstant +max-ccs-messages+ 32
  "Maximum number of change_cipher_spec messages allowed (DoS protection).")

;;; No copier is generated, because a record layer has no correct copy either,
;;; and the two ways of writing one fail differently.
;;;
;;; A shallow copy gives two layers over one pair of AEAD ciphers.  Both
;;; advance the same two sequence numbers, so each layer counts records the
;;; other one sent: the peer's numbering matches neither, and every record
;;; after the first fails to authenticate.  Under concurrency the two can also
;;; reach the same number before either increments it, which is nonce reuse.
;;; The same copy aliases the mutable buffers and cursors as well, IN-BODY,
;;; IN-PLAINTEXT, OUT-RECORD and OUT-SOURCE among them, so two layers would
;;; assemble records into one buffer and interleave what they produce.
;;;
;;; A deep copy removes the aliasing and keeps the worse half: two ciphers
;;; holding the same key at the same sequence number produce the same nonces,
;;; which is nonce reuse by another route.
;;;
;;; A caller wanting a second layer over the same connection wants the same
;;; layer shared by reference.  A caller wanting a layer of its own wants
;;; MAKE-RECORD-LAYER, or ADOPT-RECORD-LAYER when the ciphers are already live.
(defstruct (record-layer (:constructor %make-record-layer)
                         (:copier nil))
  "TLS record layer state."
  (read-cipher nil :type (or null aead-cipher))
  (write-cipher nil :type (or null aead-cipher))
  (cipher-suite 0 :type fixnum)
  (stream nil)
  (max-send-fragment +max-record-size+ :type fixnum)
  (ccs-count 0 :type fixnum)
  (request-context nil :type t)
  ;; Engine limits.  The protocol ceilings are fixed by RFC 8446 and stay
  ;; constants; these are the per-layer allocation and acceptance budgets,
  ;; which a caller may want to set lower than the ceiling.  The defaults are
  ;; the ceilings, so a layer built without them behaves as it always has.
  (max-in-ciphertext +max-record-size-with-padding+ :type fixnum)
  (max-in-plaintext +max-record-size+ :type fixnum)
  (max-out-plaintext +max-record-size+ :type fixnum)
  ;; MAX-OUT-CIPHERTEXT is deliberately consulted by nothing.  It records the
  ;; budget a caller asked for and completes the set of four, but no honest
  ;; check can be built from it, and the two places one could go are both
  ;; wrong.
  ;;
  ;; Before encryption the ciphertext size is not known.  The padding policy is
  ;; an arbitrary function of the fragment, so bounding the fragment by a
  ;; ciphertext budget in advance means guessing what that function will decide,
  ;; and a guess that comes in low silently shrinks records for no stated
  ;; reason while one that comes in high does not bound anything.
  ;;
  ;; After encryption the size is known and the refusal is too late.  Producing
  ;; the ciphertext has already advanced the write sequence number, so rejecting
  ;; the record at that point spends a sequence number on octets that never
  ;; reach the peer, and the peer counts differently from us for the rest of the
  ;; connection.  That failure surfaces as records that will not authenticate,
  ;; which reads as tampering rather than as a budget check.
  ;;
  ;; Enforcing this budget therefore needs the padding policy to state a bound
  ;; the layer can compute up front.  It is a change to that contract, not a
  ;; missing call.
  (max-out-ciphertext +max-record-size-with-padding+ :type fixnum)
  ;; Inbound cursor.  IN-PHASE says whether we are between records, partway
  ;; through the 5-byte header, or partway through the body.
  ;;
  ;; IN-HEADER carries the header bytes seen so far packed into one integer,
  ;; most significant byte first: content type in bits 32-39, legacy version
  ;; in bits 16-31, body length in bits 0-15.  Forty bits fits inside a
  ;; 62-bit SBCL fixnum, so a partially read header is an immediate value and
  ;; never reaches the heap.  The three fields are extracted on demand by the
  ;; accessors below rather than stored again.  IN-HEADER-SEEN counts the
  ;; header bytes accumulated, 0 through 5.
  (in-phase :idle :type (member :idle :header :body))
  (in-header 0 :type fixnum)
  (in-header-seen 0 :type fixnum)
  (in-body nil :type (or null octet-vector))
  (in-body-filled 0 :type fixnum)
  ;; Inbound plaintext.  IN-PLAINTEXT holds bytes that have already been
  ;; decrypted but that the caller has not taken yet, and IN-PLAINTEXT-START is
  ;; how far into them the caller has read.  The cursors above track the
  ;; ciphertext side of the same direction; these two are its plaintext side,
  ;; and mirror OUT-SOURCE / OUT-START on the outbound path.
  (in-plaintext nil :type (or null octet-vector))
  (in-plaintext-start 0 :type fixnum)
  ;; A finished record whose content type is not application data waits here
  ;; instead, whole, until the caller takes it.  The data phase still carries
  ;; alerts and post-handshake messages such as NewSessionTicket and KeyUpdate,
  ;; and adding one of those to IN-PLAINTEXT would splice it into the
  ;; application's byte stream where nothing downstream can tell it apart from
  ;; payload.
  (in-message nil :type (or null octet-vector))
  (in-message-content-type 0 :type fixnum)
  ;; Set once the caller has said the transport will send no more octets.  The
  ;; layer cannot find this out for itself: it is handed octets and never reads
  ;; a descriptor, so an empty hand-over means the transport had nothing this
  ;; time round and nothing more than that.
  (in-eof nil :type boolean)
  ;; Outbound cursor.  OUT-RECORD holds one already encrypted record that the
  ;; transport has not finished accepting, and OUT-RECORD-SENT is how many of
  ;; its bytes went out.
  ;;
  ;; The ciphertext has to be retained because encryption is not repeatable.
  ;; Producing it advanced the write direction's AEAD sequence number, and
  ;; that advance cannot be undone.  Encrypting the same fragment a second
  ;; time to retry a short write either reuses the nonce the first attempt
  ;; consumed, which breaks AEAD confidentiality outright rather than merely
  ;; failing the connection, or burns another sequence number and leaves the
  ;; peer's counter behind ours.  The only safe resumption is byte-wise, from
  ;; the ciphertext we already have.
  ;;
  ;; Next to the plaintext cursor below this pair reads as redundant
  ;; buffering, and folding it away into re-encrypt-and-retry looks tidier and
  ;; passes every test we have.  It also puts nonce reuse back.
  (out-record nil :type (or null octet-vector))
  (out-record-sent 0 :type fixnum)
  ;; The plaintext still being fragmented into records: the source vector and
  ;; the half-open span of it that has not yet been turned into records, plus
  ;; the content type every record cut from it carries.
  (out-source nil :type (or null octet-vector))
  (out-start 0 :type fixnum)
  (out-end 0 :type fixnum)
  (out-content-type 0 :type fixnum)
  ;; The layer's own outbound staging, apart from the caller's submission
  ;; above and not subject to the refusal that guards it.  OUT-FATAL holds the
  ;; plaintext of a staged fatal alert until it is framed.  OUT-QUEUE holds
  ;; warning alerts and records the layer generates itself, each one record,
  ;; as (CONTENT-TYPE . PLAINTEXT) in staging order.
  (out-fatal nil :type (or null octet-vector))
  (out-queue nil :type list)
  ;; Connection state for the readiness report.  FAILED-P is set when a fed
  ;; path signals a protocol fault or a fatal alert is staged, and is never
  ;; cleared.  FATAL-STAGED-P records that the one fatal alert was accepted.
  ;; CLOSE-STAGED-P records that close_notify was staged.
  (failed-p nil :type boolean)
  (fatal-staged-p nil :type boolean)
  (close-staged-p nil :type boolean)
  ;; Flood caps on the fed path, and the counts they bound.  A cap is how many
  ;; units are served with no non-empty application data between them; the
  ;; next one is refused.  A non-empty application-data record restarts both
  ;; counts.  MAX-KEY-UPDATES bounds KEY-UPDATE-COUNT below in the same way.
  (max-empty-records +max-empty-records+ :type (and fixnum unsigned-byte))
  (max-consecutive-alerts +max-warning-alerts+ :type (and fixnum unsigned-byte))
  (max-key-updates +max-key-updates+ :type (and fixnum unsigned-byte))
  (empty-record-count 0 :type fixnum)
  (alert-count 0 :type fixnum)
  ;; Post-handshake service state, set by ADOPT-RECORD-LAYER.  SIDE is :CLIENT
  ;; or :SERVER.  NIL marks a layer that services no handshake message and
  ;; holds each handshake record whole for RECORD-LAYER-TAKE-MESSAGE.
  (side nil :type (member nil :client :server))
  ;; The peer's and this side's application traffic secrets.  Each is a vector
  ;; this layer allocated, never one the key schedule holds, and the layer holds
  ;; no reference to the schedule: the spent stream's schedule and this layer
  ;; share no secret state that a KeyUpdate on either could advance.
  (read-traffic-secret nil :type (or null octet-vector))
  (write-traffic-secret nil :type (or null octet-vector))
  ;; What caching a NewSessionTicket needs, on a client: the resumption master
  ;; secret, also a vector this layer allocated, and the two hostnames the
  ;; blocking stream passes.  TICKET-COUNT counts tickets cached.
  (resumption-secret nil :type (or null octet-vector))
  (ticket-hostname nil :type (or null string))
  (ticket-verified-hostname nil :type (or null string))
  (ticket-count 0 :type fixnum)
  ;; Handshake octets received and not yet a whole message.  Adoption moves in
  ;; the part the blocking stream had reassembled.
  (in-handshake nil :type (or null (vector octet)))
  ;; KeyUpdate state.  KEY-UPDATE-COUNT counts KeyUpdate messages received with
  ;; no non-empty application data between them, except solicited replies.
  ;; KEY-UPDATE-REPLIES-OWED counts the KeyUpdates with update_requested this
  ;; side has staged, or sent before adoption, that no received KeyUpdate has
  ;; yet answered; a KeyUpdate received while it is positive is the reply,
  ;; decrements it, and is not counted.  OUT-KEY-UPDATES holds the plaintext of
  ;; each KeyUpdate this layer staged and has not framed, in staging order.
  ;; OUT-RECORD-KEY-UPDATE is true while the outstanding record
  ;; is one of those: acknowledging its last octet advances the write traffic
  ;; secret and installs the write keys derived from it.
  (key-update-count 0 :type fixnum)
  (key-update-replies-owed 0 :type (and fixnum unsigned-byte))
  (out-key-updates nil :type list)
  (out-record-key-update nil :type boolean))

(declaim (inline record-layer-in-content-type
                 record-layer-in-version
                 record-layer-in-length))

(defun record-layer-in-content-type (layer)
  "Content type of the inbound record header accumulated in LAYER.
   Meaningful once RECORD-LAYER-IN-HEADER-SEEN has reached 1."
  (declare (type record-layer layer))
  (ldb (byte 8 32) (record-layer-in-header layer)))

(defun record-layer-in-version (layer)
  "Legacy record version of the inbound record header accumulated in LAYER.
   Meaningful once RECORD-LAYER-IN-HEADER-SEEN has reached 3."
  (declare (type record-layer layer))
  (ldb (byte 16 16) (record-layer-in-header layer)))

(defun record-layer-in-length (layer)
  "Body length of the inbound record header accumulated in LAYER.
   Meaningful once RECORD-LAYER-IN-HEADER-SEEN has reached 5."
  (declare (type record-layer layer))
  (ldb (byte 16 0) (record-layer-in-header layer)))

(defun make-record-layer (stream &key (max-send-fragment +max-record-size+)
                                      request-context
                                      (max-in-ciphertext +max-record-size-with-padding+)
                                      (max-in-plaintext +max-record-size+)
                                      (max-out-plaintext +max-record-size+)
                                      (max-out-ciphertext +max-record-size-with-padding+)
                                      (max-empty-records +max-empty-records+)
                                      (max-consecutive-alerts +max-warning-alerts+)
                                      (max-key-updates +max-key-updates+))
  "Create a new record layer for the given stream.
   MAX-SEND-FRAGMENT sets the maximum plaintext size for outgoing records.
   REQUEST-CONTEXT is an optional cl-cancel context for timeout/cancellation support.
   MAX-IN-CIPHERTEXT, MAX-IN-PLAINTEXT, MAX-OUT-PLAINTEXT and MAX-OUT-CIPHERTEXT
   are this layer's own budgets for the four record buffers.  They default to
   the protocol ceilings, which is what the layer has always accepted; a caller
   that wants a smaller memory footprint per connection can set them lower.

   MAX-EMPTY-RECORDS, MAX-CONSECUTIVE-ALERTS, and MAX-KEY-UPDATES are the flood
   caps the fed path enforces.  Each is how many units of its kind are served
   with no non-empty application data between them before the next is refused
   with TLS-RECORD-FLOOD.  The units are empty application-data records, alert
   records, and KeyUpdate messages other than the peer's replies to this side's
   update_requested.  The three default to +MAX-EMPTY-RECORDS+,
   +MAX-WARNING-ALERTS+, and +MAX-KEY-UPDATES+."
  (%make-record-layer :stream stream
                      :max-send-fragment max-send-fragment
                      :request-context request-context
                      :max-in-ciphertext max-in-ciphertext
                      :max-in-plaintext max-in-plaintext
                      :max-out-plaintext max-out-plaintext
                      :max-out-ciphertext max-out-ciphertext
                      :max-empty-records max-empty-records
                      :max-consecutive-alerts max-consecutive-alerts
                      :max-key-updates max-key-updates))

;;; A live connection is adopted by handing over the cipher objects themselves,
;;; never key material.  An AEAD cipher owns its record sequence number, and
;;; that counter is as much a part of the connection's state as the key is: it
;;; feeds the per-record nonce on the write side, and it has to agree with the
;;; peer's count on the read side.  Rebuilding a cipher from the same key and
;;; IV yields an object that looks correct in every visible respect and starts
;;; counting from zero, which rewinds both directions at once.  On the write
;;; side that repeats nonces the connection has already spent, and the loss is
;;; confidentiality rather than the connection.  On the read side the next
;;; record simply fails to authenticate, and it presents as the peer breaking
;;; protocol rather than as anything to do with the handover.
;;;
;;; This constructor therefore accepts no key and no IV, and has no way to
;;; build a cipher.  A caller holding only key material cannot reach it at all,
;;; which is the point: avoiding the reset is not something a later reader has
;;; to know about in order to get right.

(defun adopt-record-layer (stream &key read-cipher write-cipher cipher-suite
                                       in-plaintext (in-plaintext-start 0)
                                       side read-traffic-secret write-traffic-secret
                                       resumption-secret ticket-hostname
                                       ticket-verified-hostname in-handshake
                                       (key-update-replies-owed 0)
                                       (max-send-fragment +max-record-size+)
                                       request-context
                                       (max-in-ciphertext +max-record-size-with-padding+)
                                       (max-in-plaintext +max-record-size+)
                                       (max-out-plaintext +max-record-size+)
                                       (max-out-ciphertext +max-record-size-with-padding+)
                                       (max-empty-records +max-empty-records+)
                                       (max-consecutive-alerts +max-warning-alerts+)
                                       (max-key-updates +max-key-updates+))
  "Build a record layer for STREAM from a connection that is already established.

   READ-CIPHER and WRITE-CIPHER are the live AEAD-CIPHER objects the handshake
   finished with, and both are required.  They are stored by reference, so the
   sequence number each one carries continues from wherever the handshake left
   it.  CIPHER-SUITE defaults to the suite the read cipher was built for.

   IN-PLAINTEXT is decrypted payload that has arrived but not yet been handed
   to a reader, and IN-PLAINTEXT-START is how much of it was already taken.
   The inbound ciphertext cursors are set idle, which is what a blocking
   handshake leaves behind: whole records were consumed, so no partial record
   is outstanding.

   SIDE, :CLIENT or :SERVER, enables post-handshake message service; NIL leaves
   handshake records to RECORD-LAYER-TAKE-MESSAGE whole.  READ-TRAFFIC-SECRET
   and WRITE-TRAFFIC-SECRET are the peer's and this side's application traffic
   secrets.  RESUMPTION-SECRET, TICKET-HOSTNAME, and TICKET-VERIFIED-HOSTNAME
   are what caching a NewSessionTicket needs.  The three secrets are copied into
   fresh vectors, and the layer keeps no reference to the vectors passed.
   IN-HANDSHAKE is a partly reassembled handshake message, taken by reference.
   KEY-UPDATE-REPLIES-OWED is how many KeyUpdates with update_requested this
   side sent that the peer has not yet answered; that many received KeyUpdates
   are taken as the answers and not counted toward MAX-KEY-UPDATES.

   The remaining arguments carry the meanings they have for MAKE-RECORD-LAYER."
  (unless (aead-cipher-p read-cipher)
    (error "adopt-record-layer: READ-CIPHER must be a live AEAD-CIPHER, got ~S."
           read-cipher))
  (unless (aead-cipher-p write-cipher)
    (error "adopt-record-layer: WRITE-CIPHER must be a live AEAD-CIPHER, got ~S."
           write-cipher))
  (check-type in-plaintext (or null octet-vector))
  (check-type in-plaintext-start fixnum)
  (unless (<= 0 in-plaintext-start (length (or in-plaintext #())))
    (error "adopt-record-layer: IN-PLAINTEXT-START ~S lies outside IN-PLAINTEXT."
           in-plaintext-start))
  (check-type side (member nil :client :server))
  (check-type read-traffic-secret (or null octet-vector))
  (check-type write-traffic-secret (or null octet-vector))
  (check-type resumption-secret (or null octet-vector))
  (check-type ticket-hostname (or null string))
  (check-type ticket-verified-hostname (or null string))
  (check-type in-handshake (or null (vector octet)))
  (check-type key-update-replies-owed (and fixnum unsigned-byte))
  (flet ((own-copy (secret)
           (and secret (copy-seq secret))))
    (%make-record-layer :stream stream
                        :read-cipher read-cipher
                        :write-cipher write-cipher
                        :cipher-suite (or cipher-suite
                                          (aead-cipher-cipher-suite read-cipher))
                        :max-send-fragment max-send-fragment
                        :request-context request-context
                        :max-in-ciphertext max-in-ciphertext
                        :max-in-plaintext max-in-plaintext
                        :max-out-plaintext max-out-plaintext
                        :max-out-ciphertext max-out-ciphertext
                        :max-empty-records max-empty-records
                        :max-consecutive-alerts max-consecutive-alerts
                        :max-key-updates max-key-updates
                        ;; Idle inbound ciphertext cursors, stated here rather
                        ;; than left to the slot defaults, so the assumption is
                        ;; visible at the point the layer is built.
                        :in-phase :idle
                        :in-header 0
                        :in-header-seen 0
                        :in-body nil
                        :in-body-filled 0
                        :in-plaintext in-plaintext
                        :in-plaintext-start in-plaintext-start
                        :side side
                        :read-traffic-secret (own-copy read-traffic-secret)
                        :write-traffic-secret (own-copy write-traffic-secret)
                        :resumption-secret (own-copy resumption-secret)
                        :ticket-hostname ticket-hostname
                        :ticket-verified-hostname ticket-verified-hostname
                        :in-handshake in-handshake
                        :key-update-replies-owed key-update-replies-owed)))

;;; Serving the plaintext held in IN-PLAINTEXT.
;;;
;;; The two functions below are the whole of a reader's interface to it, and
;;; they are deliberately stated in terms of octets and a caller-owned
;;; destination.  A reader driven by an event loop has no Gray stream to read
;;; through and no way to block, so it cannot be handed a stream; it wakes with
;;; a buffer it already owns, asks how much is there, and takes what fits.
;;;
;;; TAKE writes into that buffer rather than returning a fresh vector.  The
;;; caller almost always has somewhere for the octets to go already, and this
;;; path runs once per wakeup on every connection, so returning a vector would
;;; put an allocation on it that the caller immediately copies out of and
;;; discards.  It also makes partial consumption the ordinary case rather than a
;;; special one: the caller states how much room it has, and the cursor advances
;;; by exactly what was written.

(defun record-layer-plaintext-available (layer)
  "How many decrypted octets LAYER is holding that no reader has taken yet."
  (declare (type record-layer layer))
  (let ((held (record-layer-in-plaintext layer)))
    (if held
        (- (length held) (record-layer-in-plaintext-start layer))
        0)))

(defun record-layer-take-plaintext (layer buffer &key (start 0) (end (length buffer)))
  "Move LAYER's held plaintext into BUFFER between START and END.

   Writes as many octets as will fit, advances the cursor past them, and returns
   how many were written.  A return of zero means the layer is holding nothing,
   which is a normal answer rather than an error: it is what a reader sees once
   it has drained the handover and has to wait on the transport for more.

   Draining releases the vector instead of leaving an exhausted one behind, so
   the layer stops holding decrypted octets the moment the last of them is taken
   and an empty layer has one representation rather than two.  A span outside
   BUFFER signals TLS-RECORD-LAYER-MISUSE."
  (declare (type record-layer layer)
           (type octet-vector buffer))
  (unless (<= 0 start end (length buffer))
    (error 'tls-record-layer-misuse
           :format-control "record-layer-take-plaintext: [~D,~D) lies outside a buffer of ~D octets."
           :format-arguments (list start end (length buffer))))
  (let ((held (record-layer-in-plaintext layer)))
    (if (null held)
        0
        (let* ((from (record-layer-in-plaintext-start layer))
               (available (- (length held) from))
               (taken (min available (- end start))))
          (declare (type fixnum from available taken))
          (when (plusp taken)
            (replace buffer held
                     :start1 start :end1 (+ start taken)
                     :start2 from :end2 (+ from taken)))
          (if (= taken available)
              (setf (record-layer-in-plaintext layer) nil
                    (record-layer-in-plaintext-start layer) 0)
              (setf (record-layer-in-plaintext-start layer) (+ from taken)))
          taken))))

(defun record-layer-install-keys (layer direction key iv cipher-suite)
  "Install a cipher built from KEY and IV for DIRECTION, :READ or :WRITE, with
   its sequence number at zero.

   Signals TLS-CRYPTO-ERROR, and installs nothing, when KEY equals the key of
   the cipher DIRECTION already holds.  A key changes only with its traffic
   secret, and a cipher rebuilt from the key in use restarts the sequence
   number, which on the write side reuses nonces."
  (let ((current (ecase direction
                   (:read (record-layer-read-cipher layer))
                   (:write (record-layer-write-cipher layer)))))
    (when (and current (equalp key (aead-cipher-key current)))
      (error 'tls-crypto-error
             :operation "key install"
             :message (format nil "the ~(~A~) key is already in use"
                              direction))))
  (let ((cipher (make-aead cipher-suite key iv)))
    (ecase direction
      (:read (setf (record-layer-read-cipher layer) cipher))
      (:write (setf (record-layer-write-cipher layer) cipher)))
    (setf (record-layer-cipher-suite layer) cipher-suite)))

(defun record-layer-advance-traffic-key (layer direction)
  "Advance LAYER's traffic secret for DIRECTION, :READ or :WRITE, one KeyUpdate
   generation (RFC 8446 Section 7.2), and install the keys derived from the new
   secret.  Returns NIL.

   On the fed path this is the only route to a new cipher, and the keys come
   from the advanced secret alone.  The secret in use is
   overwritten with zeros once replaced.  Signals TLS-CRYPTO-ERROR, changing
   nothing, when DIRECTION holds no traffic secret or when
   RECORD-LAYER-INSTALL-KEYS refuses the derived key."
  (declare (type record-layer layer))
  (let ((suite (record-layer-cipher-suite layer))
        (secret (ecase direction
                  (:read (record-layer-read-traffic-secret layer))
                  (:write (record-layer-write-traffic-secret layer)))))
    (unless secret
      (error 'tls-crypto-error
             :operation "key update"
             :message (format nil "no ~(~A~) traffic secret to advance" direction)))
    (let ((next (key-schedule-update-traffic-secret secret suite)))
      (multiple-value-bind (key iv) (derive-traffic-keys next suite)
        (record-layer-install-keys layer direction key iv suite))
      (ecase direction
        (:read (setf (record-layer-read-traffic-secret layer) next))
        (:write (setf (record-layer-write-traffic-secret layer) next)))
      (fill secret 0)
      nil)))

(defun record-layer-read (layer)
  "Read and potentially decrypt a record from the record layer.
   Returns (VALUES content-type plaintext).
   Uses WITH-BUFFER-CONTEXT so pool-allocated read buffers inside
   read-tls-record are automatically recycled on scope exit.
   The returned fragment is always a fresh exact-sized buffer safe
   for use beyond the context scope.

   Signals TLS-PLAINTEXT-PENDING if the layer is still holding decrypted octets
   that no reader has taken.  Those octets came off the connection ahead of
   anything this call would read, so serving a new record first would deliver
   the stream out of order.  RECORD-LAYER-TAKE-PLAINTEXT drains them; this
   function will not, because a caller that asked for a record and was handed
   held-over plaintext instead has been answered a different question."
  (let ((pending (record-layer-plaintext-available layer)))
    (when (plusp pending)
      (error 'tls-plaintext-pending :available pending)))
  (check-tls-context)
  (with-buffer-context (*buffer-pool*)
    (let* ((record (read-tls-record (record-layer-stream layer)
                                     (record-layer-request-context layer)))
           (content-type (tls-record-content-type record))
           (fragment (tls-record-fragment record))
           (cipher (record-layer-read-cipher layer)))
      ;; Handle change_cipher_spec (ignored in TLS 1.3 but may be sent)
      (when (= content-type +content-type-change-cipher-spec+)
        ;; Count CCS messages to prevent DoS
        (incf (record-layer-ccs-count layer))
        (when (> (record-layer-ccs-count layer) +max-ccs-messages+)
          (record-layer-write-alert layer +alert-level-fatal+ +alert-unexpected-message+)
          (error 'tls-handshake-error
                 :message ":TOO_MANY_EMPTY_FRAGMENTS: Too many change_cipher_spec messages"))
        ;; Just return and let caller handle/ignore
        (return-from record-layer-read
          (values content-type fragment)))
      ;; If encryption is established, all records MUST be encrypted (content-type 23)
      ;; RFC 8446 Section 5.1: After the handshake keys are installed, all records
      ;; except CCS must use the encrypted record format (application_data wrapper)
      (when cipher
        (unless (= content-type +content-type-application-data+)
          (record-layer-write-alert layer +alert-level-fatal+ +alert-unexpected-message+)
          (error 'tls-handshake-error
                 :message (format nil ":INVALID_OUTER_RECORD_TYPE: Expected encrypted record (23), got ~D"
                                 content-type)))
        ;; Decrypt the record — stack-allocate the 5-byte AAD header
        (let ((header (make-array 5 :element-type '(unsigned-byte 8) :initial-element 0)))
          (declare (type (simple-array (unsigned-byte 8) (5)) header)
                   (dynamic-extent header))
          (setf (aref header 0) content-type
                (aref header 1) (ldb (byte 8 8) (tls-record-version record))
                (aref header 2) (ldb (byte 8 0) (tls-record-version record))
                (aref header 3) (ldb (byte 8 8) (length fragment))
                (aref header 4) (ldb (byte 8 0) (length fragment)))
          ;; tls13-decrypt-record returns (plaintext, content-type)
          ;; We need to return (content-type, plaintext)
          ;; Catch record overflow to send alert before re-raising
          (handler-bind ((tls-record-overflow
                           (lambda (c)
                             (declare (ignore c))
                             (record-layer-write-alert layer
                                                       +alert-level-fatal+
                                                       +alert-record-overflow+))))
            (multiple-value-bind (plaintext inner-content-type)
                (tls13-decrypt-record cipher fragment header)
              (return-from record-layer-read
                (values inner-content-type plaintext))))))
      ;; No encryption - return plaintext record
      (values content-type fragment))))

(defun record-layer-write (layer content-type data &key (start 0) (end (length data)))
  "Write and potentially encrypt a record to the record layer.
   START/END bound the region of DATA to send, avoiding a subseq copy when the
   caller already holds the payload in a larger buffer."
  (let* ((cipher (record-layer-write-cipher layer))
         (stream (record-layer-stream layer)))
    (if cipher
        ;; Encrypted write.  tls13-encrypt-record copies DATA[start,end) into
        ;; its own inner buffer, so no slice needs to be materialized here.
        (let* ((encrypted (tls13-encrypt-record cipher content-type data
                                                :start start :end end))
               (record (make-tls-record
                        :content-type +content-type-application-data+
                        :version +tls-1.2+
                        :fragment encrypted)))
          (write-tls-record stream record))
        ;; Plaintext write - only materialize a slice when one is requested.
        (let ((record (make-plaintext-record
                       content-type
                       (if (and (= start 0) (= end (length data)))
                           data
                           (subseq data start end)))))
          (write-tls-record stream record)))))

(defun record-layer-write-alert (layer level description)
  "Write an alert record."
  (let ((data (octet-vector level description)))
    (record-layer-write layer +content-type-alert+ data)))

(defun record-layer-write-handshake (layer handshake-data)
  "Write a handshake record, fragmenting if necessary."
  (record-layer-write-fragmented layer +content-type-handshake+ handshake-data))

(defun record-layer-write-application-data (layer data &key (start 0) (end (length data)))
  "Write application data, fragmenting if necessary.
   START/END bound the region of DATA to send."
  (record-layer-write-fragmented layer +content-type-application-data+ data
                                 :start start :end end))

(defun record-layer-write-change-cipher-spec (layer)
  "Write a dummy change_cipher_spec record for middlebox compatibility.
   Per RFC 8446 Appendix D.4, TLS 1.3 implementations SHOULD send
   a single CCS record immediately after the first ClientHello (client)
   or ServerHello (server) for compatibility with broken middleboxes.
   The CCS record is always sent unencrypted with content byte 0x01."
  (let* ((ccs-data (octet-vector 1))  ; Single byte 0x01
         (record (make-tls-record :content-type +content-type-change-cipher-spec+
                                  :version +tls-1.2+
                                  :fragment ccs-data)))
    (write-tls-record (record-layer-stream layer) record)))

;;;; Record Fragmentation

(defun fragment-data (data max-size)
  "Split DATA into fragments of at most MAX-SIZE bytes.
   Returns a list of octet vectors."
  (if (<= (length data) max-size)
      (list data)
      (loop for start from 0 below (length data) by max-size
            collect (subseq data start (min (+ start max-size) (length data))))))

(defun record-layer-write-fragmented (layer content-type data
                                      &key (start 0) (end (length data)))
  "Write DATA[start,end) as potentially multiple records, fragmenting if
   necessary.  Respects the max-send-fragment setting of the record layer.
   MAX-SEND-FRAGMENT is the maximum plaintext payload size before encryption.
   Fragments are written as bounded slices of DATA, so no per-fragment subseq
   copies are allocated."
  (let ((max-size (record-layer-max-send-fragment layer)))
    (if (<= (- end start) max-size)
        (record-layer-write layer content-type data :start start :end end)
        (loop for s from start below end by max-size
              do (record-layer-write layer content-type data
                                     :start s :end (min end (+ s max-size)))))))

;;;; Sending Records Without a Stream
;;;
;;; The writers above hand a record to a stream and return once the stream has
;;; taken all of it.  A caller driven by an event loop has no stream and cannot
;;; wait: it asks what it should try to send, sends whatever the transport
;;; happens to accept this time round, and comes back later for the rest.  The
;;; functions below are the whole of that interface, and like the inbound pair
;;; they speak in octets and spans rather than in anything the caller could
;;; mistake for a connection.
;;;
;;; Nothing above changes.  RECORD-LAYER-WRITE and RECORD-LAYER-WRITE-FRAGMENTED
;;; still encrypt straight to the stream, which is what every existing caller
;;; does and what the Gray stream needs.

(defun record-layer-submission-pending-p (layer)
  "True while a framed record of LAYER is not fully acknowledged or the caller's
   submission has plaintext left to frame.  This is the condition under which
   RECORD-LAYER-SUBMIT-PLAINTEXT refuses a second submission; records the layer
   staged for itself do not enter it."
  (declare (type record-layer layer))
  (or (and (record-layer-out-record layer) t)
      (< (record-layer-out-start layer) (record-layer-out-end layer))))

(defun record-layer-output-pending-p (layer)
  "True while LAYER owes the transport octets: a framed record not yet fully
   acknowledged, plaintext of the caller's submission not yet framed, or an
   alert, KeyUpdate, or record the layer staged for itself.  Frames nothing
   and spends no sequence number."
  (declare (type record-layer layer))
  (or (record-layer-submission-pending-p layer)
      (and (record-layer-out-fatal layer) t)
      (and (record-layer-out-key-updates layer) t)
      (and (record-layer-out-queue layer) t)))

(defun record-layer-output-remaining (layer)
  "How many octets LAYER has still to hand out, as a diagnostic total.

   This is not a wire count.  The part already framed is ciphertext.  The rest is
   plaintext not yet cut into records, from the caller's submission and from the
   alerts and records the layer staged for itself, and encryption and padding
   change what that part finally weighs on the wire."
  (declare (type record-layer layer))
  (+ (let ((record (record-layer-out-record layer)))
       (if record
           (- (length record) (record-layer-out-record-sent layer))
           0))
     (- (record-layer-out-end layer) (record-layer-out-start layer))
     (length (or (record-layer-out-fatal layer) #()))
     (loop for plaintext in (record-layer-out-key-updates layer)
           sum (length plaintext))
     (loop for (nil . plaintext) in (record-layer-out-queue layer)
           sum (length plaintext))))

(defun record-layer-submit-plaintext (layer content-type data
                                      &key (start 0) (end (length data)))
  "Stage DATA[start,end) to go out as records of CONTENT-TYPE.  Returns how many
   octets were staged.

   The layer keeps a reference to DATA and cuts records from it as the transport
   takes them, so the caller must leave those octets alone until the layer has
   drained.  Nothing is encrypted here.  The first fragment is produced by
   RECORD-LAYER-PENDING-OUTPUT and not before, so a submission that is never
   asked for costs no sequence number.

   Signals TLS-OUTPUT-IN-FLIGHT rather than replacing a submission that has not
   finished draining.  Replacing one would drop octets the peer is already owed,
   in the middle of a record it has started receiving, and the layer has no way
   to tell the peer that the rest is not coming.

   Signals TLS-RECORD-LAYER-ENDED once the layer has failed or close_notify has
   been staged, because the payload would follow a fatal alert or a close onto
   the wire.

   An empty span stages nothing and produces no record.  A span outside DATA
   signals TLS-RECORD-LAYER-MISUSE."
  (declare (type record-layer layer)
           (type octet-vector data))
  (unless (<= 0 start end (length data))
    (error 'tls-record-layer-misuse
           :format-control "record-layer-submit-plaintext: [~D,~D) lies outside a buffer of ~D octets."
           :format-arguments (list start end (length data))))
  (cond ((record-layer-failed-p layer)
         (error 'tls-record-layer-ended
                :content-type content-type :operation :submit :cause :failed))
        ((record-layer-close-staged-p layer)
         (error 'tls-record-layer-ended
                :content-type content-type :operation :submit :cause :close-notify)))
  (when (record-layer-submission-pending-p layer)
    (error 'tls-output-in-flight
           :content-type (record-layer-out-content-type layer)
           :outstanding (record-layer-output-remaining layer)))
  (setf (record-layer-out-source layer) data
        (record-layer-out-start layer) start
        (record-layer-out-end layer) end
        (record-layer-out-content-type layer) content-type)
  (- end start))

(defun record-layer-fail (layer)
  "Put LAYER in the failed state and abandon any partly read inbound record.

   Results already held stay takeable.  The feed accepts nothing further, and
   the outbound side stays usable, so an alert can be staged and drained."
  (declare (type record-layer layer))
  (setf (record-layer-failed-p layer) t
        (record-layer-in-phase layer) :idle
        (record-layer-in-header layer) 0
        (record-layer-in-header-seen layer) 0
        (record-layer-in-body-filled layer) 0)
  layer)

(defun record-layer-stage-record (layer content-type data)
  "Queue DATA as one record of CONTENT-TYPE that LAYER generated itself, behind
   anything already queued.  Returns NIL.

   The queue is the layer's own.  Staging into it never signals
   TLS-OUTPUT-IN-FLIGHT, and the record goes out after the caller's submission,
   in staging order.  DATA is copied and is never fragmented, so it must fit the
   fragment limit.

   Signals TLS-RECORD-LAYER-ENDED once the layer has failed or close_notify has
   been staged."
  (declare (type record-layer layer)
           (type fixnum content-type)
           (type octet-vector data))
  (cond ((record-layer-failed-p layer)
         (error 'tls-record-layer-ended
                :content-type content-type :operation :stage-record :cause :failed))
        ((record-layer-close-staged-p layer)
         (error 'tls-record-layer-ended
                :content-type content-type :operation :stage-record
                :cause :close-notify)))
  (let ((limit (min (record-layer-max-send-fragment layer)
                    (record-layer-max-out-plaintext layer))))
    (when (> (length data) limit)
      (error "record-layer-stage-record: a record of ~D octets exceeds the fragment limit of ~D."
             (length data) limit)))
  (setf (record-layer-out-queue layer)
        (nconc (record-layer-out-queue layer)
               (list (cons content-type (copy-seq data)))))
  nil)

(defun record-layer-stage-alert (layer level description)
  "Stage an alert of LEVEL and DESCRIPTION in LAYER's own outbound queue.
   Returns how many octets of the caller's submission were discarded, which is
   zero for a warning alert.

   A warning alert queues behind the caller's submission and behind records the
   layer has already staged.  Staging close_notify ends the outbound direction:
   later submissions and warning alerts are refused, and the readiness report
   is (:CLOSED) once the alert has drained.

   A fatal alert is the next record framed once the record now outstanding has
   fully drained.  Staging it discards the unframed remainder of the caller's
   submission and empties the layer's queue, unframed KeyUpdates included.  A
   KeyUpdate already framed still installs its write keys on its final
   acknowledgement, so the alert follows it under those keys.  It also fails
   the layer, which
   ends the inbound direction.  The outstanding record is left exactly as it was
   handed out: its octets are owed to the peer, and producing them spent a
   sequence number.

   Never signals TLS-OUTPUT-IN-FLIGHT.  Signals TLS-RECORD-LAYER-ENDED for a
   warning alert once the layer has failed or close_notify has been staged, and
   for a fatal alert once one has been staged or close_notify has drained.
   A fatal alert is therefore accepted at most once, and not at all once
   close_notify has drained.  A level other than 1 or 2 signals
   TLS-RECORD-LAYER-MISUSE, and a description that is not an octet signals
   TLS-RECORD-LAYER-ARGUMENT-TYPE-ERROR."
  (declare (type record-layer layer))
  (unless (or (eql level +alert-level-warning+) (eql level +alert-level-fatal+))
    (error 'tls-record-layer-misuse
           :format-control "record-layer-stage-alert: alert level ~S is neither warning (1) nor fatal (2)."
           :format-arguments (list level)))
  (unless (typep description '(unsigned-byte 8))
    (error 'tls-record-layer-argument-type-error
           :datum description
           :expected-type '(unsigned-byte 8)
           :format-control "record-layer-stage-alert: alert description ~S is not an octet."
           :format-arguments (list description)))
  (flet ((refuse (cause)
           (error 'tls-record-layer-ended
                  :content-type +content-type-alert+ :operation :alert :cause cause)))
    (let ((alert (octet-vector level description)))
      (cond
        ((= level +alert-level-fatal+)
         (cond ((record-layer-fatal-staged-p layer) (refuse :failed))
               ((and (record-layer-close-staged-p layer)
                     (not (record-layer-output-pending-p layer)))
                (refuse :close-notify)))
         (let ((discarded (- (record-layer-out-end layer)
                             (record-layer-out-start layer))))
           ;; Only the plaintext cursor moves.  OUT-RECORD is left as handed out.
           (setf (record-layer-out-source layer) nil
                 (record-layer-out-start layer) 0
                 (record-layer-out-end layer) 0
                 (record-layer-out-queue layer) nil
                 (record-layer-out-key-updates layer) nil
                 (record-layer-out-fatal layer) alert
                 (record-layer-fatal-staged-p layer) t)
           (record-layer-fail layer)
           discarded))
        (t
         (cond ((record-layer-failed-p layer) (refuse :failed))
               ((record-layer-close-staged-p layer) (refuse :close-notify)))
         (setf (record-layer-out-queue layer)
               (nconc (record-layer-out-queue layer)
                      (list (cons +content-type-alert+ alert))))
         (when (= description +alert-close-notify+)
           (setf (record-layer-close-staged-p layer) t))
         0)))))

(defun record-layer-stage-key-update (layer request-update)
  "Stage a KeyUpdate whose request_update field is REQUEST-UPDATE in LAYER's own
   staging, behind any KeyUpdate already staged.  Returns NIL.

   A staged KeyUpdate is the next record framed once the outstanding record has
   drained, unless a fatal alert is staged, which drops it.  Acknowledging its
   last octet advances the write keys.  A REQUEST-UPDATE of 1, update_requested,
   adds one to the replies the peer owes, so its answer is not counted toward
   the key-update cap.  Signals TLS-RECORD-LAYER-ENDED, with operation
   :KEY-UPDATE, once the layer has failed or close_notify has been staged."
  (declare (type record-layer layer)
           (type (unsigned-byte 8) request-update))
  (cond ((record-layer-failed-p layer)
         (error 'tls-record-layer-ended
                :content-type +content-type-handshake+ :operation :key-update
                :cause :failed))
        ((record-layer-close-staged-p layer)
         (error 'tls-record-layer-ended
                :content-type +content-type-handshake+ :operation :key-update
                :cause :close-notify)))
  (setf (record-layer-out-key-updates layer)
        (nconc (record-layer-out-key-updates layer)
               (list (wrap-handshake-message +handshake-key-update+
                                             (octet-vector request-update)))))
  (when (= request-update 1)
    (incf (record-layer-key-update-replies-owed layer)))
  nil)

(defun record-layer-request-key-update (layer &key (request-peer-update t))
  "Stage a KeyUpdate from LAYER, so that later records go out under new write
   keys.  Returns NIL.

   The KeyUpdate is framed at the next record boundary, ahead of any unframed
   part of the caller's submission, and goes out under the current write keys.
   Once the transport has acknowledged its last octet, the write traffic secret
   advances one generation and every later record is encrypted under keys
   derived from it.  With REQUEST-PEER-UPDATE, the default, the KeyUpdate
   carries update_requested and the peer answers with a KeyUpdate of its own,
   which the feed services.  A KeyUpdate staged and not yet framed also answers
   a peer's update_requested, so no second one is staged for it.

   Never signals TLS-OUTPUT-IN-FLIGHT.  Signals TLS-RECORD-LAYER-ENDED, with
   operation :KEY-UPDATE, once the layer has failed or close_notify has been
   staged.  Signals TLS-RECORD-LAYER-MISUSE for a layer holding no write traffic
   secret, or, with REQUEST-PEER-UPDATE, no read traffic secret."
  (declare (type record-layer layer))
  (unless (and (record-layer-write-traffic-secret layer)
               (or (not request-peer-update)
                   (record-layer-read-traffic-secret layer)))
    (error 'tls-record-layer-misuse
           :format-control "record-layer-request-key-update: the layer holds no ~:[write~;read~] traffic secret; check that the layer came from ADOPT-RECORD-LAYER-FROM-TLS-STREAM on a finished handshake."
           :format-arguments (list (and (record-layer-write-traffic-secret layer) t))))
  ;; update_requested is 1 and update_not_requested is 0.  The named constants
  ;; are defined with the handshake messages, which load after this file.
  (record-layer-stage-key-update layer (if request-peer-update 1 0)))

(defun record-layer-frame-record (layer content-type source from to)
  "Frame SOURCE[from,to) as one whole wire record of CONTENT-TYPE, header and
   body together, and hold it as LAYER's outstanding record.  Returns the record.

   With a write cipher installed the fragment is encrypted, which advances the
   cipher's sequence number once, and the record carries the application_data
   outer type.  Without one the record carries CONTENT-TYPE in the clear."
  (declare (type record-layer layer)
           (type fixnum content-type from to)
           (type octet-vector source))
  (let ((cipher (record-layer-write-cipher layer)))
    (multiple-value-bind (body body-start body-end outer-type)
        (if cipher
            (let ((encrypted (tls13-encrypt-record cipher content-type source
                                                   :start from :end to)))
              (values encrypted 0 (length encrypted)
                      +content-type-application-data+))
            (values source from to content-type))
      (let* ((body-length (- body-end body-start))
             (record (make-octet-vector (+ 5 body-length))))
        (declare (type fixnum body-length))
        (setf (aref record 0) outer-type
              (aref record 1) (ldb (byte 8 8) +tls-1.2+)
              (aref record 2) (ldb (byte 8 0) +tls-1.2+)
              (aref record 3) (ldb (byte 8 8) body-length)
              (aref record 4) (ldb (byte 8 0) body-length))
        (replace record body :start1 5 :start2 body-start :end2 body-end)
        (setf (record-layer-out-record layer) record
              (record-layer-out-record-sent layer) 0)
        record))))

(defun record-layer-frame-next-record (layer)
  "Frame the next record LAYER owes the transport and hold it as the outstanding
   record.  Returns the record, or NIL once nothing is staged.

   The record is cut from the first of these that holds anything:
     1. a staged fatal alert;
     2. a KeyUpdate the layer staged, in staging order;
     3. the caller's submission, one fragment of it;
     4. the layer's own queue, one record, in staging order.
   Staging a fatal alert empties the queue, drops unframed KeyUpdates, and
   discards the unframed part of the submission, so nothing follows it.  A
   KeyUpdate precedes the submission because RFC 8446 Section 4.6.3 requires
   the response to an update_requested before the next application data
   record.  A framed KeyUpdate is marked so that RECORD-LAYER-ACK-OUTPUT
   installs the next write keys on its final acknowledgement.

   This is the one place on this path where the write cipher's sequence number
   advances, and it advances once per record.  Everything downstream works from
   the octets returned here and never encrypts again, which is why anything that
   can refuse the fragment is checked before the cipher is touched: a refusal
   after encryption would have spent a sequence number on a record that never
   goes out, and the peer would count differently from us for the rest of the
   connection."
  (declare (type record-layer layer))
  (let ((fatal (record-layer-out-fatal layer)))
    (when fatal
      (return-from record-layer-frame-next-record
        (prog1 (record-layer-frame-record layer +content-type-alert+
                                          fatal 0 (length fatal))
          (setf (record-layer-out-fatal layer) nil)))))
  (let ((key-update (first (record-layer-out-key-updates layer))))
    (when key-update
      (return-from record-layer-frame-next-record
        (prog1 (record-layer-frame-record layer +content-type-handshake+
                                          key-update 0 (length key-update))
          (pop (record-layer-out-key-updates layer))
          (setf (record-layer-out-record-key-update layer) t)))))
  (let ((source (record-layer-out-source layer))
        (from (record-layer-out-start layer))
        (to (record-layer-out-end layer)))
    (declare (type fixnum from to))
    (if (or (null source) (>= from to))
        ;; Spent.  Release the caller's vector rather than keep an exhausted
        ;; reference to it, so a drained layer holds nothing of theirs.
        (setf (record-layer-out-source layer) nil
              (record-layer-out-start layer) 0
              (record-layer-out-end layer) 0)
        (let ((limit (min (record-layer-max-send-fragment layer)
                          (record-layer-max-out-plaintext layer))))
          (declare (type fixnum limit))
          (when (< limit 1)
            (error 'tls-record-layer-misuse
                   :format-control "record-layer-pending-output: a fragment limit of ~D octets can carry nothing."
                   :format-arguments (list limit)))
          (let ((stop (min to (+ from limit))))
            (declare (type fixnum stop))
            (return-from record-layer-frame-next-record
              (prog1 (record-layer-frame-record layer
                                                (record-layer-out-content-type layer)
                                                source from stop)
                (setf (record-layer-out-start layer) stop)))))))
  (let ((entry (first (record-layer-out-queue layer))))
    (when entry
      (prog1 (record-layer-frame-record layer (car entry)
                                        (cdr entry) 0 (length (cdr entry)))
        (pop (record-layer-out-queue layer))))))

(defun record-layer-pending-output (layer)
  "The octets LAYER wants the transport to send, as (VALUES vector start end).

   Returns (VALUES NIL 0 0) when there is nothing to send.  Otherwise the span
   is the unacknowledged tail of one whole wire record, and the caller sends as
   much of it as the transport will take, then says how much that was with
   RECORD-LAYER-ACK-OUTPUT.  Asking again without acknowledging anything returns
   the same span: a record is framed once and then held until it has all gone.

   A record is framed and encrypted here only when no record is outstanding and
   something is staged; RECORD-LAYER-FRAME-NEXT-RECORD states the order.  A
   fragment of the caller's submission is at most the smaller of
   MAX-SEND-FRAGMENT and the layer's MAX-OUT-PLAINTEXT budget.  To ask whether
   anything is owed without framing, use RECORD-LAYER-READINESS or
   RECORD-LAYER-OUTPUT-PENDING-P.

   The vector belongs to the layer and its contents must not be modified.  It is
   the only copy of that ciphertext there will ever be, because encryption is
   not repeatable: the sequence number that produced it has already advanced,
   and re-encrypting the fragment to try again either reuses the nonce this
   record spent or burns the next one and leaves the peer counting differently.
   A short write is resumed from these octets or not at all."
  (declare (type record-layer layer))
  (let ((record (or (record-layer-out-record layer)
                    (record-layer-frame-next-record layer))))
    (if (null record)
        (values nil 0 0)
        (values record (record-layer-out-record-sent layer) (length record)))))

(defun record-layer-ack-output (layer count)
  "Tell LAYER that the transport accepted COUNT octets of the span it handed out.
   Returns how many octets of the current record are still outstanding.

   The cursor advances by COUNT, and once the last octet of a record is
   acknowledged the record is released so the next fragment can be framed.
   Until then RECORD-LAYER-PENDING-OUTPUT keeps offering the rest of the same
   ciphertext, continuing from exactly where this left off.  Acknowledging the
   last octet of a KeyUpdate the layer sent advances the write traffic secret
   and installs the write keys derived from it, so every later record, a fatal
   alert included, goes out under them.

   Signals TLS-OUTPUT-ACK-OVERRUN for a count larger than what was outstanding,
   including any count at all when nothing was.  This cursor is the only thing
   that decides where a resumed record continues from: a count that is too large
   skips ciphertext the peer needs, and one that is too small repeats octets it
   has already had.  Either way the peer sees a record that will not
   authenticate, and it reads as the connection being tampered with rather than
   as a miscounted write.  Signals TLS-RECORD-LAYER-ARGUMENT-TYPE-ERROR, a
   TYPE-ERROR, for a count that is not a non-negative integer."
  (declare (type record-layer layer))
  (unless (typep count '(integer 0))
    (error 'tls-record-layer-argument-type-error
           :datum count
           :expected-type '(integer 0)
           :format-control "record-layer-ack-output: COUNT ~S is not a non-negative integer."
           :format-arguments (list count)))
  (let* ((record (record-layer-out-record layer))
         (sent (record-layer-out-record-sent layer))
         (size (if record (length record) 0))
         (outstanding (- size sent)))
    (declare (type fixnum sent size outstanding))
    (when (> count outstanding)
      (error 'tls-output-ack-overrun
             :content-type (record-layer-out-content-type layer)
             :acknowledged count
             :outstanding outstanding))
    (let ((now (+ sent count)))
      (declare (type fixnum now))
      (cond ((null record) 0)
            ((= now size)
             (setf (record-layer-out-record layer) nil
                   (record-layer-out-record-sent layer) 0)
             ;; The last octet of a KeyUpdate this layer sent.  The KeyUpdate
             ;; record went out under the old write keys; every record framed
             ;; after it goes out under the new ones.
             (when (record-layer-out-record-key-update layer)
               (setf (record-layer-out-record-key-update layer) nil)
               (record-layer-advance-traffic-key layer :write))
             0)
            (t
             (setf (record-layer-out-record-sent layer) now)
             (- size now))))))

;;;; Reading records from a transport that hands them over in pieces
;;;
;;; READ-TLS-RECORD waits on a stream and does not come back until it holds a
;;; whole record.  Its place in that record lives on the stack: the running
;;; total inside READ-EXACT-BYTES, and the header, length and body locals of
;;; READ-TLS-RECORD itself.  A read suspended part way through a record
;;; therefore cannot be resumed, because the part already in hand has nowhere
;;; to wait.  The functions below are the other way round.  The caller owns the
;;; socket, reads whatever the transport happens to have, and hands the octets
;;; in; the layer keeps its place between calls, in the inbound cursor slots on
;;; the structure.
;;;
;;; The layer is given no descriptor and asks for none.  There is no call in
;;; here that can block, and none that can discover an end of file, so the
;;; caller is the only party in a position to see the transport close and says
;;; so with RECORD-LAYER-NOTE-TRANSPORT-EOF.  Keeping that separate from the
;;; feed is the point rather than an inconvenience: on a non-blocking transport
;;; "nothing arrived this time round" is the commonest answer there is, and it
;;; is news about the moment, not about whether the peer is finished.
;;; READ-EXACT-BYTES reads no progress as end of file, which is sound for the
;;; blocking stream it serves and would be an invented close here.
;;;
;;; Nothing above changes.  RECORD-LAYER-READ still pulls whole records off a
;;; stream, which is what the Gray stream needs.

(defun record-layer-transport-eof-p (layer)
  "True once the caller has said the transport will deliver no further octets."
  (declare (type record-layer layer))
  (record-layer-in-eof layer))

(defun record-layer-input-pending-p (layer)
  "True while LAYER is part way through a record it has not finished reading."
  (declare (type record-layer layer))
  (not (eq (record-layer-in-phase layer) :idle)))

(defun record-layer-message-available-p (layer)
  "True while LAYER holds a finished record that is not application data."
  (declare (type record-layer layer))
  (and (record-layer-in-message layer) t))

(defun record-layer-inbound-held-p (layer)
  "True while LAYER is holding a finished result that no reader has taken.

   The layer has room for one at a time, so while this is true it consumes no
   ciphertext.  Draining it with RECORD-LAYER-TAKE-PLAINTEXT or
   RECORD-LAYER-TAKE-MESSAGE is what lets the next record through."
  (declare (type record-layer layer))
  (or (plusp (record-layer-plaintext-available layer))
      (record-layer-message-available-p layer)))

(defun record-layer-input-wanted (layer)
  "How many more octets LAYER needs to finish the unit it is on, so a caller
   can size its next read instead of guessing.

   Five while the layer is between records or part way through a header, and
   the remainder of the body once the header has arrived.

   Zero says do not offer anything, for one of three reasons: the layer is
   still holding a finished result nobody has taken, the caller has already
   said the transport is at end of file, or the layer has failed.  A feed made
   anyway would consume nothing, so this count and the feed agree about what
   the layer will take."
  (declare (type record-layer layer))
  (cond ((record-layer-failed-p layer) 0)
        ((record-layer-in-eof layer) 0)
        ((record-layer-inbound-held-p layer) 0)
        ((eq (record-layer-in-phase layer) :body)
         (- (record-layer-in-length layer)
            (record-layer-in-body-filled layer)))
        (t (- 5 (record-layer-in-header-seen layer)))))

(defun record-layer-readiness (layer)
  "What LAYER wants from its driver now, as a fresh list of keywords.  Frames
   nothing, encrypts nothing, and spends no sequence number.

   :NEEDS-READ    not at end of file, not failed, nothing held, and the feed
                  takes more ciphertext.
   :NEEDS-WRITE   a framed record is not fully acknowledged, or a submission,
                  alert, or staged record has plaintext still to frame.
   :ESTABLISHED   no fault raised and no close completed.
   :CLOSED        reported alone: end of file with nothing owed, or
                  close_notify staged and fully drained.
   :FAILED        a protocol fault was raised from a fed path or a fatal alert
                  staged.  Accompanied by :NEEDS-WRITE while anything is owed.
   :NEEDS-TASK    not reported by this version.  It names work outstanding that
                  is not I/O: run it off the loop, then call RECORD-LAYER-READINESS
                  again.

   An empty interest set is not an idle connection.  While a finished result is
   held the report is (:ESTABLISHED) alone, and RECORD-LAYER-MESSAGE-AVAILABLE-P
   and RECORD-LAYER-PLAINTEXT-AVAILABLE report what is held.  Sleep only when the
   report holds no interest and nothing is held.  Results held at :CLOSED or
   :FAILED stay takeable."
  (declare (type record-layer layer))
  (let ((owed (record-layer-output-pending-p layer)))
    (cond ((record-layer-failed-p layer)
           (if owed (list :failed :needs-write) (list :failed)))
          ((and (not owed)
                (or (record-layer-in-eof layer)
                    (record-layer-close-staged-p layer)))
           (list :closed))
          (t
           (let ((report (list :established)))
             (when owed
               (push :needs-write report))
             (when (plusp (record-layer-input-wanted layer))
               (push :needs-read report))
             report)))))

(defun record-layer-begin-inbound-body (layer)
  "Vet the header LAYER has just finished reading and make room for the body it
   declares.

   The checks are the ones READ-TLS-RECORD makes, with the layer's own inbound
   ciphertext budget applied on top of the protocol ceiling, and they run before
   any room is made so nothing is buffered on behalf of a peer that has already
   sent an invalid header.  The content type range is what rejects an SSLv2 record
   whose first octet has its high bit set, which would otherwise declare a
   length the layer would sit and wait for.

   No alert is written.  This path has no stream to write one to; the caller
   that owns the socket stages one with RECORD-LAYER-STAGE-ALERT.

   A rejection reached through RECORD-LAYER-FEED-CIPHERTEXT fails the layer,
   which abandons the record and refuses further octets, so no part of a record
   with a rejected header reaches a reader."
  (declare (type record-layer layer))
  (let ((content-type (record-layer-in-content-type layer))
        (length (record-layer-in-length layer))
        (limit (min (record-layer-max-in-ciphertext layer)
                    +max-record-size-with-padding+)))
    (declare (type fixnum content-type length limit))
    (unless (and (>= content-type +content-type-change-cipher-spec+)
                 (<= content-type 24))
      (error 'tls-decode-error
             :message (format nil ":WRONG_VERSION_NUMBER: Invalid content type ~D (not a valid TLS record)"
                              content-type)))
    (when (> length limit)
      (error 'tls-record-overflow :size length :max-size limit))
    ;; Reuse the previous body only when it is exactly the size wanted.  What
    ;; goes to the cipher has to be the record and nothing else, so an
    ;; over-large buffer would have to be trimmed into a fresh one anyway.
    (let ((body (record-layer-in-body layer)))
      (unless (and body (= (length body) length))
        (setf (record-layer-in-body layer) (make-octet-vector length))))
    (setf (record-layer-in-body-filled layer) 0
          (record-layer-in-phase layer) :body)))

;;;; Post-handshake messages
;;;
;;; A layer with a SIDE services the handshake messages the peer may send in
;;; the data phase, by the route the blocking stream uses.  What that route
;;; needs, the resumption secret and the hostnames, crossed at adoption with
;;; the two application traffic secrets, and none of it has an external name.
;;; A serviced message is never held for RECORD-LAYER-TAKE-MESSAGE.

(defun record-layer-service-key-update (layer message)
  "Act on MESSAGE, one whole KeyUpdate with its header, received by LAYER after
   the handshake (RFC 8446 Section 4.6.3).  Returns NIL.

   Advances the read traffic secret one generation and installs the read keys
   derived from it, so the next record is read under the peer's new keys.  For
   update_requested, stages a KeyUpdate with update_not_requested, unless one
   this layer staged is still unframed, which answers the request, or
   close_notify has been staged, after which no application data follows.

   The checks run before any key changes, in this order:
     a body other than one octet signals TLS-DECODE-ERROR;
     a layer holding no read traffic secret signals
     TLS-POST-HANDSHAKE-UNSERVICED;
     a KeyUpdate received while a reply to this side's update_requested is
     owed is that reply, and is not counted; any other KeyUpdate past
     MAX-KEY-UPDATES with no non-empty application data since the count
     restarted signals TLS-RECORD-FLOOD of kind :KEY-UPDATES;
     a request_update other than 0 or 1 signals TLS-KEY-UPDATE-REQUEST-INVALID;
     further octets after the KeyUpdate in its record signal
     TLS-HANDSHAKE-ERROR, because a key change must fall on a record boundary
     (RFC 8446 Section 5.1)."
  (declare (type record-layer layer))
  (unless (= (length message) 5)
    (error 'tls-decode-error
           :message ":DECODE_ERROR: KeyUpdate message wrong length"))
  (unless (record-layer-read-traffic-secret layer)
    (error 'tls-post-handshake-unserviced
           :content-type +content-type-handshake+
           :message-type +handshake-key-update+))
  ;; Any KeyUpdate received while a reply is owed is taken as that reply, since
  ;; the peer's own request may cross this side's in flight.
  (if (plusp (record-layer-key-update-replies-owed layer))
      (decf (record-layer-key-update-replies-owed layer))
      (when (> (incf (record-layer-key-update-count layer))
               (record-layer-max-key-updates layer))
        (error 'tls-record-flood
               :content-type +content-type-handshake+
               :kind :key-updates
               :limit (record-layer-max-key-updates layer))))
  ;; update_not_requested is 0 and update_requested is 1.  The named constants
  ;; are defined with the handshake messages, which load after this file.
  (let ((request (aref message 4)))
    (unless (<= request 1)
      (error 'tls-key-update-request-invalid
             :content-type +content-type-handshake+
             :request-update request))
    (when (plusp (length (or (record-layer-in-handshake layer) #())))
      (error 'tls-handshake-error
             :message ":UNEXPECTED_MESSAGE: KeyUpdate is not the last message in its record"))
    (record-layer-advance-traffic-key layer :read)
    (when (and (= request 1)
               (not (record-layer-close-staged-p layer))
               (null (record-layer-out-key-updates layer)))
      (record-layer-stage-key-update layer 0))
    nil))

(defun record-layer-service-handshake-message (layer message)
  "Act on MESSAGE, one whole handshake message with its header, received by
   LAYER after the handshake.

   A NewSessionTicket at a client is parsed and cached by
   PROCESS-NEW-SESSION-TICKET, the blocking stream's route, which holds the
   ticket cache lock; RECORD-LAYER-TICKETS-CACHED counts it.  Nothing is cached
   without a resumption secret and a hostname, as on the blocking stream.

   A KeyUpdate, at either side, goes to RECORD-LAYER-SERVICE-KEY-UPDATE, whose
   conditions pass through.  Signals TLS-HANDSHAKE-ERROR for a NewSessionTicket
   at a server and for any other type.  A client never sends a NewSessionTicket.  A CertificateRequest is
   legal after the handshake only when the client offered post_handshake_auth,
   and this library's client never offers it.  Parsing a
   NewSessionTicket signals TLS-DECODE-ERROR or TLS-HANDSHAKE-ERROR for a
   malformed one."
  (declare (type record-layer layer))
  (let ((type (aref message 0)))
    (cond ((and (= type +handshake-new-session-ticket+)
                (eq (record-layer-side layer) :client))
           (let ((ticket (handshake-message-body (parse-handshake-message message)))
                 (secret (record-layer-resumption-secret layer))
                 (hostname (record-layer-ticket-hostname layer)))
             (when (and secret hostname)
               (process-new-session-ticket ticket secret
                                           (record-layer-cipher-suite layer)
                                           hostname
                                           (record-layer-ticket-verified-hostname layer))
               (incf (record-layer-ticket-count layer)))))
          ((= type +handshake-key-update+)
           (record-layer-service-key-update layer message))
          (t
           (error 'tls-handshake-error
                  :message (format nil ":UNEXPECTED_MESSAGE: ~A received by a ~(~A~) after the handshake"
                                   (handshake-message-name type)
                                   (record-layer-side layer)))))))

(defun record-layer-service-handshake (layer fragment)
  "Add FRAGMENT, the plaintext of one handshake record, to LAYER's reassembly
   buffer, and service every whole message the buffer then holds, in order.
   What remains is the start of a message the next handshake record continues.

   Signals TLS-DECODE-ERROR for an empty FRAGMENT, and TLS-HANDSHAKE-ERROR when
   a message header declares more than *MAX-HANDSHAKE-MESSAGE-SIZE*, checked as
   soon as the header is buffered, as on the blocking stream.  Conditions from
   RECORD-LAYER-SERVICE-HANDSHAKE-MESSAGE pass through."
  (declare (type record-layer layer)
           (type octet-vector fragment))
  (when (zerop (length fragment))
    (error 'tls-decode-error
           :message ":DECODE_ERROR: Zero-length handshake record"))
  (flet ((check-size ()
           ;; NIL in place of a record layer: this layer stages no alert itself.
           (check-handshake-buffer-size (record-layer-in-handshake layer) nil
                                        :max-body-size *max-handshake-message-size*)))
    (setf (record-layer-in-handshake layer)
          (handshake-buffer-append (record-layer-in-handshake layer) fragment))
    (check-size)
    (loop while (handshake-buffer-has-complete-message-p (record-layer-in-handshake layer))
          do (multiple-value-bind (message remaining)
                 (handshake-buffer-extract-message (record-layer-in-handshake layer))
               (setf (record-layer-in-handshake layer) remaining)
               (record-layer-service-handshake-message layer message)))
    (check-size)))

(defun check-handshake-not-interleaved (buffer content-type record-layer)
  "Refuse a record of CONTENT-TYPE, already opened, when it is not handshake and
   BUFFER, a handshake reassembly buffer, holds part of a message.  RFC 8446
   Section 5.1 forbids any other record between the fragments of one handshake
   message.  Returns NIL when the record may proceed.

   Signals TLS-HANDSHAKE-INTERLEAVED otherwise.  When RECORD-LAYER is non-NIL, a
   fatal unexpected_message alert is written on it first, and a failed write is
   ignored; with NIL, no alert is written and the caller stages one."
  (when (and (/= content-type +content-type-handshake+)
             (plusp (length (or buffer #()))))
    (when record-layer
      (ignore-errors
        (record-layer-write-alert record-layer
                                  +alert-level-fatal+
                                  +alert-unexpected-message+)))
    (error 'tls-handshake-interleaved
           :content-type content-type
           :message (format nil ":UNEXPECTED_RECORD: Content type ~D inside a fragmented handshake message"
                            content-type)))
  nil)

(defun record-layer-hold-inbound (layer content-type plaintext)
  "Put the finished PLAINTEXT of one record where a reader will look for it.

   Application data joins the plaintext RECORD-LAYER-TAKE-PLAINTEXT serves, so a
   reader takes octets and never has to know how many records they arrived in.
   On a layer with a SIDE, a handshake record goes to
   RECORD-LAYER-SERVICE-HANDSHAKE and is not held.  Anything else is kept whole
   and apart for RECORD-LAYER-TAKE-MESSAGE.  An
   application-data record carrying nothing is dropped rather than held: it
   delivers no octets, and holding an empty vector would stall the feed until
   somebody took a payload that does not exist.

   The layer's inbound plaintext budget is applied here, which is the first
   point at which the size is known.

   The flood caps are applied here too, because a dropped record never reaches
   the caller and so cannot be counted by it.  Signals TLS-RECORD-FLOOD for the
   empty application-data record or the alert record one past its cap; the
   refused record is not held.  A non-empty application-data record restarts
   all three counts: empty records, alert records, and KeyUpdate messages.

   While the reassembly buffer holds part of a handshake message, a record other
   than handshake signals TLS-HANDSHAKE-INTERLEAVED before any other check, and
   is neither held nor counted (RFC 8446 Section 5.1).  The exception is an
   alert of two octets whose level octet is fatal: it is held as at any other
   time, so the driver reads the peer's alert.  Only the level octet is read."
  (declare (type record-layer layer)
           (type fixnum content-type)
           (type octet-vector plaintext))
  (unless (and (= content-type +content-type-alert+)
               (= (length plaintext) 2)
               (= (aref plaintext 0) +alert-level-fatal+))
    (check-handshake-not-interleaved (record-layer-in-handshake layer) content-type nil))
  (let ((limit (min (record-layer-max-in-plaintext layer) +max-record-size+)))
    (declare (type fixnum limit))
    (when (> (length plaintext) limit)
      (error 'tls-record-overflow :size (length plaintext) :max-size limit)))
  (cond ((= content-type +content-type-application-data+)
         (cond ((plusp (length plaintext))
                (setf (record-layer-empty-record-count layer) 0
                      (record-layer-alert-count layer) 0
                      (record-layer-key-update-count layer) 0
                      (record-layer-in-plaintext layer) plaintext
                      (record-layer-in-plaintext-start layer) 0))
               ((> (incf (record-layer-empty-record-count layer))
                   (record-layer-max-empty-records layer))
                (error 'tls-record-flood
                       :content-type content-type
                       :kind :empty-records
                       :limit (record-layer-max-empty-records layer)))))
        ((and (= content-type +content-type-handshake+)
              (record-layer-side layer))
         (record-layer-service-handshake layer plaintext))
        (t
         (when (and (= content-type +content-type-alert+)
                    (> (incf (record-layer-alert-count layer))
                       (record-layer-max-consecutive-alerts layer)))
           (error 'tls-record-flood
                  :content-type content-type
                  :kind :alerts
                  :limit (record-layer-max-consecutive-alerts layer)))
         (setf (record-layer-in-message layer) plaintext
               (record-layer-in-message-content-type layer) content-type)))
  content-type)

(defun record-layer-complete-inbound-record (layer)
  "Turn the record LAYER has just finished reading into a result a reader can
   take, and put the inbound cursors back to idle for the next one.

   Decryption is the same one RECORD-LAYER-READ performs, reached the same way
   and happening once for this record.

   The cursors go idle before anything that can signal, so a record the layer
   refuses leaves it between records rather than stuck part way through one.
   IN-BODY is kept, because the next record of the same size can reuse it."
  (declare (type record-layer layer))
  (let ((content-type (record-layer-in-content-type layer))
        (version (record-layer-in-version layer))
        (length (record-layer-in-length layer))
        (body (record-layer-in-body layer))
        (cipher (record-layer-read-cipher layer)))
    (declare (type fixnum content-type version length))
    (setf (record-layer-in-phase layer) :idle
          (record-layer-in-header layer) 0
          (record-layer-in-header-seen layer) 0
          (record-layer-in-body-filled layer) 0)
    (flet ((fragment ()
             ;; The body buffer stays with the layer and is written over by the
             ;; next record, so what leaves here is a copy.
             (let ((copy (make-octet-vector length)))
               (replace copy body :end2 length)
               copy)))
      (cond
        ;; change_cipher_spec means nothing in TLS 1.3 and is not encrypted,
        ;; but middleboxes still expect to see it, so peers still send it.  The
        ;; count is what stops an endless stream of them.
        ((= content-type +content-type-change-cipher-spec+)
         ;; Refused before it is counted when it splits a handshake message.
         (check-handshake-not-interleaved (record-layer-in-handshake layer) content-type nil)
         ;; A layer with a SIDE exists only after the handshake, and RFC 8446
         ;; Section 5 forbids change_cipher_spec after the peer's Finished.
         (when (record-layer-side layer)
           (error 'tls-handshake-error
                  :message ":UNEXPECTED_RECORD: change_cipher_spec after the handshake"))
         (incf (record-layer-ccs-count layer))
         (when (> (record-layer-ccs-count layer) +max-ccs-messages+)
           (error 'tls-handshake-error
                  :message ":TOO_MANY_EMPTY_FRAGMENTS: Too many change_cipher_spec messages"))
         (record-layer-hold-inbound layer content-type (fragment)))
        (cipher
         ;; RFC 8446 Section 5.1: once keys are installed every record except
         ;; change_cipher_spec arrives wrapped as application_data.
         (unless (= content-type +content-type-application-data+)
           (error 'tls-handshake-error
                  :message (format nil ":INVALID_OUTER_RECORD_TYPE: Expected encrypted record (23), got ~D"
                                   content-type)))
         (let ((header (make-array 5 :element-type '(unsigned-byte 8)
                                     :initial-element 0)))
           (declare (type (simple-array (unsigned-byte 8) (5)) header)
                    (dynamic-extent header))
           ;; The AAD is the header as it arrived, legacy version included, so
           ;; it has to be rebuilt from what was received rather than from what
           ;; a sender would have written.
           (setf (aref header 0) content-type
                 (aref header 1) (ldb (byte 8 8) version)
                 (aref header 2) (ldb (byte 8 0) version)
                 (aref header 3) (ldb (byte 8 8) length)
                 (aref header 4) (ldb (byte 8 0) length))
           (with-buffer-context (*buffer-pool*)
             (multiple-value-bind (plaintext inner-content-type)
                 (tls13-decrypt-record cipher body header)
               ;; RFC 8446 Section 5: change_cipher_spec is never protected,
               ;; and an inner type other than alert, handshake, or
               ;; application_data is unexpected_message.  The interleave check
               ;; runs first, as for the plaintext kind.
               (unless (member inner-content-type
                               '(#.+content-type-alert+
                                 #.+content-type-handshake+
                                 #.+content-type-application-data+))
                 (check-handshake-not-interleaved (record-layer-in-handshake layer)
                                                  inner-content-type nil)
                 (error 'tls-handshake-error
                        :message (format nil ":UNEXPECTED_RECORD: protected record of inner content type ~D"
                                         inner-content-type)))
               (record-layer-hold-inbound layer inner-content-type plaintext)))))
        (t
         (record-layer-hold-inbound layer content-type (fragment)))))))

(defun record-layer-feed-ciphertext (layer data &key (start 0) (end (length data)))
  "Hand LAYER the ciphertext octets DATA[start,end) exactly as they came off the
   transport.  Returns how many of them it took.

   Taking fewer than offered is ordinary and the caller re-offers the rest.  The
   layer stops at the end of a record, so a hand-over spanning a boundary is
   consumed as far as that boundary and no further; it also takes nothing at all
   while it is still holding a finished result, which is how it asks the caller
   to slow down rather than losing a record.  RECORD-LAYER-INPUT-WANTED says
   which of those the caller is looking at before it bothers to read.

   Octets go into the header until five have arrived, then into the body for as
   many as the header declared, and the layer resumes at that exact point on the
   next call however the hand-overs happen to be cut.  A record fed one octet at
   a time and the same record fed whole produce the same result.

   Finishing a record decrypts it and leaves the plaintext for
   RECORD-LAYER-TAKE-PLAINTEXT or, when it is not application data,
   RECORD-LAYER-TAKE-MESSAGE.  On a layer with a SIDE a handshake record
   is serviced instead and held for neither; see
   RECORD-LAYER-SERVICE-HANDSHAKE.

   An empty hand-over is not an end of file.  It says the transport had nothing
   this time round, takes nothing, and changes nothing; only
   RECORD-LAYER-NOTE-TRANSPORT-EOF says the peer is finished.  Offering octets
   after that has been said is a caller error, because there is no way for them
   to have arrived.  That error, and a span outside DATA, signal
   TLS-RECORD-LAYER-MISUSE and leave the layer as it was.

   Any error raised while reading a record fails the layer before the condition
   reaches any handler, and abandons the partly read record: a protocol fault,
   and equally a condition no part of the engine anticipated.  The exception is
   a condition CLASSIFY-RECORD-FAULT answers :DRIVER-FAULT, which leaves the
   layer as it was.  Once the
   layer has failed, octets offered signal TLS-RECORD-LAYER-ENDED, and an empty
   hand-over takes nothing.

   The flood caps are faults of this kind.  An empty application-data record,
   an alert record, or a KeyUpdate message over its cap signals
   TLS-RECORD-FLOOD.  Each cap counts units of its kind with no non-empty
   application data between them.
   For any condition signalled here, CLASSIFY-RECORD-FAULT returns one of three
   answers: :ALERT with the alert owed, :DRIVER-FAULT with no alert, or
   :UNCLASSIFIED with a fatal internal_error."
  (declare (type record-layer layer)
           (type octet-vector data))
  (unless (<= 0 start end (length data))
    (error 'tls-record-layer-misuse
           :format-control "record-layer-feed-ciphertext: [~D,~D) lies outside a buffer of ~D octets."
           :format-arguments (list start end (length data))))
  (when (and (record-layer-in-eof layer) (< start end))
    (error 'tls-record-layer-misuse
           :format-control "record-layer-feed-ciphertext: ~D octet~:P offered after the transport was declared closed."
           :format-arguments (list (- end start))))
  (when (and (record-layer-failed-p layer) (< start end))
    (error 'tls-record-layer-ended :operation :feed :cause :failed))
  (if (or (record-layer-failed-p layer)
          (record-layer-inbound-held-p layer))
      0
      ;; Fail closed: any error from reading a record fails the layer before a
      ;; handler runs, except the driver's own misuse, which leaves it as it was.
      (handler-bind ((error (lambda (condition)
                              (unless (eq (classify-record-fault condition) :driver-fault)
                                (record-layer-fail layer)))))
        (let ((from start))
          (declare (type fixnum from))
          (when (eq (record-layer-in-phase layer) :idle)
            (setf (record-layer-in-phase layer) :header
                  (record-layer-in-header layer) 0
                  (record-layer-in-header-seen layer) 0))
          (when (eq (record-layer-in-phase layer) :header)
            ;; Each octet is placed at the bit position it occupies in the packed
            ;; header, rather than shifted in from the right, so the content type
            ;; and the legacy version can be read off a header that is not
            ;; complete yet.
            (loop while (and (< from end)
                             (< (record-layer-in-header-seen layer) 5))
                  do (let ((seen (record-layer-in-header-seen layer)))
                       (declare (type fixnum seen))
                       (setf (record-layer-in-header layer)
                             (logior (record-layer-in-header layer)
                                     (ash (aref data from) (* 8 (- 4 seen))))
                             (record-layer-in-header-seen layer) (1+ seen))
                       (incf from)))
            (when (= 5 (record-layer-in-header-seen layer))
              (record-layer-begin-inbound-body layer)))
          (when (eq (record-layer-in-phase layer) :body)
            (let* ((filled (record-layer-in-body-filled layer))
                   (length (record-layer-in-length layer))
                   (take (min (- length filled) (- end from))))
              (declare (type fixnum filled length take))
              (when (plusp take)
                (replace (record-layer-in-body layer) data
                         :start1 filled :end1 (+ filled take)
                         :start2 from :end2 (+ from take))
                (setf (record-layer-in-body-filled layer) (+ filled take))
                (incf from take))
              (when (= (record-layer-in-body-filled layer) length)
                (record-layer-complete-inbound-record layer))))
          (- from start)))))

(defun record-layer-take-message (layer)
  "The finished record LAYER is holding that is not application data, as
   (VALUES content-type plaintext), or (VALUES NIL NIL) when it holds none.

   Alerts still arrive during the data phase, and they come out here rather than
   in the application's byte stream, where nothing downstream could tell them
   from payload.  The content type is the inner one for a record that was
   encrypted.

   A layer with a SIDE services handshake records itself and never holds one
   here: a NewSessionTicket at a client is cached, and
   RECORD-LAYER-TICKETS-CACHED counts it; a KeyUpdate rekeys the read side and,
   when it asks, stages a KeyUpdate in reply; any other handshake message fails
   the layer.  It never holds a plaintext change_cipher_spec either: one fails
   the layer with TLS-HANDSHAKE-ERROR.  A layer whose SIDE is NIL holds each
   handshake record, and each plaintext change_cipher_spec record, here whole.
   On every layer, a protected record whose inner type is change_cipher_spec,
   or is not alert, handshake, or application_data, fails the layer with
   TLS-HANDSHAKE-ERROR and is not held.
   ADOPT-RECORD-LAYER-FROM-TLS-STREAM gives a SIDE to the layer it returns for a
   client or server stream.

   Taking the record releases it and lets the feed run again.  Until it is taken
   RECORD-LAYER-FEED-CIPHERTEXT consumes nothing: the layer holds one finished
   record at a time, and making room by overwriting would drop an alert the
   caller had not seen yet."
  (declare (type record-layer layer))
  (let ((message (record-layer-in-message layer)))
    (if (null message)
        (values nil nil)
        (let ((content-type (record-layer-in-message-content-type layer)))
          (declare (type fixnum content-type))
          (setf (record-layer-in-message layer) nil
                (record-layer-in-message-content-type layer) 0)
          (values content-type message)))))

(defun record-layer-tickets-cached (layer)
  "How many NewSessionTicket messages LAYER has received and put in the session
   ticket cache.  A driver compares it before and after a feed to learn that a
   ticket arrived.  Side-effect free."
  (declare (type record-layer layer))
  (record-layer-ticket-count layer))

(defun record-layer-note-transport-eof (layer)
  "Tell LAYER that the transport is closed and no further octets can arrive.

   This is the only way the layer can learn it, and it is deliberately not
   something a feed can express.  A feed of zero octets says the transport had
   nothing to give this time round, which on a non-blocking transport is the
   commonest answer there is and says nothing about whether the peer is
   finished.  Reading the two as the same thing is what READ-EXACT-BYTES does,
   correctly, because on a blocking stream a read that makes no progress has
   already waited; here nothing has waited for anything.

   At a record boundary the close is just the end of the octet stream and this
   returns.  Whether the peer ended things properly is a question about
   close_notify and is settled above the record layer.  Part way through a
   record it is a truncation and TLS-INCOMPLETE-RECORD-ERROR is signalled,
   naming what the record still needed.  The flag is set before that, and the
   truncation fails the layer and abandons the partial record, so a caller that
   handles the error finds the end of file flag set and a readiness report
   carrying :FAILED."
  (declare (type record-layer layer))
  (setf (record-layer-in-eof layer) t)
  (when (record-layer-input-pending-p layer)
    (let* ((body-phase (eq (record-layer-in-phase layer) :body))
           (truncation
             (make-condition
              'tls-incomplete-record-error
              :message (format nil "Truncated record: transport closed with ~D octet~:P of the ~A outstanding"
                               (if body-phase
                                   (- (record-layer-in-length layer)
                                      (record-layer-in-body-filled layer))
                                   (- 5 (record-layer-in-header-seen layer)))
                               (if body-phase "body" "header"))
              :part (if body-phase :fragment :header)
              :expected (if body-phase (record-layer-in-length layer) 5)
              :received (if body-phase
                            (record-layer-in-body-filled layer)
                            (record-layer-in-header-seen layer)))))
      (record-layer-fail layer)
      (error truncation)))
  (values))

;;;; Answering a fault
;;;
;;; A driver catches whatever a record engine verb signals and has to decide
;;; whether the peer is owed an alert.  The table below is the whole of that
;;; decision.  A condition is matched by its exact class, never by a parent, so
;;; a subclass nobody has reviewed falls through to the default rather than
;;; inheriting an answer.  The default carries a fatal internal_error: a
;;; condition nobody anticipated ends the connection with an alert on the wire,
;;; never in silence.

(defun record-fault-answer-table ()
  "The reviewed answers, as a list of (CONDITION-CLASS ANSWER LEVEL DESCRIPTION).
   ANSWER is :ALERT with the alert owed, or :DRIVER-FAULT with NIL for both."
  '((tls-record-overflow :alert #.+alert-level-fatal+ #.+alert-record-overflow+)
    (tls-decode-error :alert #.+alert-level-fatal+ #.+alert-decode-error+)
    (tls-incomplete-record-error :alert #.+alert-level-fatal+ #.+alert-decode-error+)
    (tls-handshake-error :alert #.+alert-level-fatal+ #.+alert-unexpected-message+)
    (tls-handshake-interleaved :alert #.+alert-level-fatal+ #.+alert-unexpected-message+)
    (tls-mac-error :alert #.+alert-level-fatal+ #.+alert-bad-record-mac+)
    (tls-crypto-error :alert #.+alert-level-fatal+ #.+alert-internal-error+)
    (tls-record-flood :alert #.+alert-level-fatal+ #.+alert-unexpected-message+)
    (tls-post-handshake-unserviced :alert #.+alert-level-fatal+ #.+alert-internal-error+)
    (tls-key-update-request-invalid :alert #.+alert-level-fatal+ #.+alert-illegal-parameter+)
    (tls-output-in-flight :driver-fault nil nil)
    (tls-output-ack-overrun :driver-fault nil nil)
    (tls-record-layer-ended :driver-fault nil nil)
    (tls-plaintext-pending :driver-fault nil nil)
    (tls-stream-spent :driver-fault nil nil)
    (tls-record-layer-misuse :driver-fault nil nil)
    (tls-record-layer-argument-type-error :driver-fault nil nil)))

(defun classify-record-fault (condition)
  "What a driver owes the peer for CONDITION, caught from a record engine verb,
   as (VALUES answer level description).

   :ALERT          a protocol fault.  LEVEL and DESCRIPTION are the alert to
                   stage with RECORD-LAYER-STAGE-ALERT before closing.
   :DRIVER-FAULT   the driver's own misuse of a verb, for example:
                     a span outside its buffer;
                     an acknowledgement overrun;
                     a call after the direction ended.
                   LEVEL and DESCRIPTION are NIL.  No alert is owed, and the
                   layer is as it was before the call.
   :UNCLASSIFIED   any condition the table does not name, a subclass of a named
                   one included.  LEVEL and DESCRIPTION are a fatal
                   internal_error, to be staged exactly as for :ALERT.

   Staging whenever LEVEL is non-NIL is therefore correct for every answer.
   Signals nothing and changes nothing."
  (declare (type condition condition))
  (let ((row (assoc (class-name (class-of condition)) (record-fault-answer-table))))
    (if row
        (destructuring-bind (answer level description) (rest row)
          (values answer level description))
        (values :unclassified +alert-level-fatal+ +alert-internal-error+))))

;;;; Alert Processing

(defun process-alert (content &optional record-layer)
  "Process an alert record and signal appropriate condition.
   RECORD-LAYER, if provided, is used to send response alerts before erroring."
  (when (< (length content) 2)
    ;; Send decode_error alert for malformed alerts
    (when record-layer
      (handler-case
          (record-layer-write-alert record-layer +alert-level-fatal+ +alert-decode-error+)
        (error () nil)))
    (error 'tls-error :message ":BAD_ALERT: Alert too short"))
  ;; An alert record must be exactly 2 bytes - reject "double alerts"
  (when (> (length content) 2)
    (when record-layer
      (handler-case
          (record-layer-write-alert record-layer +alert-level-fatal+ +alert-decode-error+)
        (error () nil)))
    (error 'tls-error :message ":BAD_ALERT: Alert record too long"))
  (let ((level (aref content 0))
        (description (aref content 1)))
    ;; close_notify is a clean shutdown; respond with our own close_notify if possible
    (when (= description +alert-close-notify+)
      (when record-layer
        (handler-case
            (record-layer-write-alert record-layer +alert-level-warning+ +alert-close-notify+)
          (error () nil)))
      (error 'tls-connection-closed :clean t))
    ;; Check for invalid alert level or unknown alert description
    ;; Valid alert levels are 1 (warning) and 2 (fatal)
    (unless (or (= level +alert-level-warning+) (= level +alert-level-fatal+))
      (when record-layer
        (handler-case
            (record-layer-write-alert record-layer +alert-level-fatal+ +alert-illegal-parameter+)
          (error () nil)))
      (error 'tls-error
             :message (format nil ":UNKNOWN_ALERT_TYPE: Unknown alert level ~D" level)))
    ;; Check for unknown alert description - send illegal_parameter
    (unless (known-alert-description-p description)
      (when record-layer
        (handler-case
            (record-layer-write-alert record-layer +alert-level-fatal+ +alert-illegal-parameter+)
          (error () nil)))
      (error 'tls-error
             :message (format nil ":UNKNOWN_ALERT_TYPE: Unknown alert type ~D" description)))
    ;; RFC 8446 Section 6: In TLS 1.3, all alerts except close_notify and
    ;; user_canceled MUST be sent at fatal level.
    (when (= level +alert-level-warning+)
      (cond
        ;; user_canceled warning is allowed in TLS 1.3 - ignore it
        ((= description +alert-user-canceled+)
         (return-from process-alert nil))
        ;; All other warning alerts are forbidden in TLS 1.3
        (t
         ;; Send decode_error alert for invalid warning alerts (per BoringSSL expectation)
         (when record-layer
           (handler-case
               (record-layer-write-alert record-layer +alert-level-fatal+ +alert-decode-error+)
             (error () nil)))
         ;; Treat forbidden warning alerts as fatal protocol error
         (error 'tls-error
                :message (format nil ":BAD_ALERT: Invalid warning-level alert in TLS 1.3: ~A"
                                (alert-description-name description))))))
    ;; All other alerts (fatal level) signal an error
    (error 'tls-alert-error :level level :description description)))
