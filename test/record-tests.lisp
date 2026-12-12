;;; test/record-tests.lisp --- TLS record layer tests
;;;
;;; SPDX-License-Identifier: MIT
;;;
;;; Copyright (C) 2026 Anthony Green <green@moxielogic.com>
;;;
;;; Tests for the TLS 1.3 record layer including framing,
;;; encryption, and padding.

(in-package #:boomer/test)

(def-suite record-tests
  :description "Tests for TLS record layer")

(in-suite record-tests)

;;;; Note: hex-to-bytes and bytes-equal are defined in crypto-tests.lisp

;;;; Record Header Tests

(test record-header-format
  "Test TLS record header format"
  ;; TLS 1.3 record header: content_type (1) + legacy_version (2) + length (2)
  (let ((header (make-array 5 :element-type '(unsigned-byte 8)
                              :initial-contents '(23 3 3 0 5))))
    ;; Content type 23 = application_data
    (is (= (aref header 0) 23)
        "Content type should be application_data (23)")
    ;; Legacy version 0x0303 = TLS 1.2
    (is (= (aref header 1) 3) "Legacy version major should be 3")
    (is (= (aref header 2) 3) "Legacy version minor should be 3")
    ;; Length
    (is (= (logior (ash (aref header 3) 8) (aref header 4)) 5)
        "Length should be 5")))

;;;; Content Type Tests

(test content-type-constants
  "Verify content type constants"
  (is (= boomer::+content-type-change-cipher-spec+ 20))
  (is (= boomer::+content-type-alert+ 21))
  (is (= boomer::+content-type-handshake+ 22))
  (is (= boomer::+content-type-application-data+ 23)))

;;;; Record Size Limits

(test record-size-constants
  "Verify record size limit constants"
  (is (= boomer::+max-record-size+ 16384)
      "Max record size should be 2^14 (16384)")
  (is (= boomer::+max-record-size-with-padding+ 16640)
      "Max encrypted record should be 2^14 + 256 (16640) per RFC 8446 §5.4"))

(test full-size-record-roundtrip
  "A record at or near the 16384-byte maximum must encrypt and decrypt
   correctly with both cipher suites.  Regression for the padding-cap term
   in tls13-encrypt-record going negative above content-len 16367, which
   once shrank the inner buffer below the content length."
  (dolist (suite (list boomer::+tls-chacha20-poly1305-sha256+
                       boomer::+tls-aes-128-gcm-sha256+))
    (dolist (len (list 16367 16368 boomer::+max-record-size+))
      (let* ((key (boomer::make-octet-vector 32))
             (iv (boomer::make-octet-vector 12))
             (enc (boomer::make-aead suite key iv))
             (dec (boomer::make-aead suite key iv))
             (pt (boomer::make-octet-vector len)))
        (dotimes (i len) (setf (aref pt i) (mod i 251)))
        (let* ((rec (boomer::tls13-encrypt-record enc 23 pt))
               (hdr (boomer::octet-vector 23 3 3
                                            (ldb (byte 8 8) (length rec))
                                            (ldb (byte 8 0) (length rec)))))
          (multiple-value-bind (out content-type)
              (boomer::tls13-decrypt-record dec rec hdr)
            (is (= content-type 23)
                "suite ~4,'0X len ~D: content type survives" suite len)
            (is (equalp out pt)
                "suite ~4,'0X len ~D: plaintext round-trips" suite len)))))))

;;;; AEAD Nonce Construction (RFC 8446 Section 5.3)

(test aead-nonce-construction
  "Test AEAD nonce XOR construction"
  ;; per_record_nonce = sequence_number XOR static_iv
  (let ((static-iv (hex-to-bytes "cf782b88dd83549aadf1e984"))
        (sequence-0 (hex-to-bytes "000000000000000000000000"))
        (sequence-1 (hex-to-bytes "000000000000000000000001")))
    ;; Sequence 0: nonce should equal static IV
    (let ((nonce-0 (map '(vector (unsigned-byte 8)) #'logxor static-iv sequence-0)))
      (is (bytes-equal nonce-0 static-iv)
          "Nonce for sequence 0 should equal static IV"))
    ;; Sequence 1: last byte should be XORed
    (let ((nonce-1 (map '(vector (unsigned-byte 8)) #'logxor static-iv sequence-1)))
      (is (= (aref nonce-1 11) (logxor (aref static-iv 11) 1))
          "Nonce for sequence 1 should have last byte XORed with 1"))))

;;;; TLS 1.3 Inner Plaintext Format

(test inner-plaintext-format
  "Test TLS 1.3 inner plaintext structure"
  ;; TLSInnerPlaintext = content + ContentType + zeros (padding)
  (let* ((content (flexi-streams:string-to-octets "Hello" :external-format :utf-8))
         (content-type 23)  ; application_data
         (padding-length 3)
         (inner-length (+ (length content) 1 padding-length))
         (inner (make-array inner-length :element-type '(unsigned-byte 8)
                                         :initial-element 0)))
    ;; Fill content
    (replace inner content)
    ;; Set content type byte
    (setf (aref inner (length content)) content-type)
    ;; Padding is zeros (already initialized)

    (is (= (length inner) 9)
        "Inner plaintext length should be content + type + padding")
    (is (= (aref inner 5) 23)
        "Content type byte should be at position after content")
    (is (zerop (aref inner 8))
        "Padding bytes should be zero")))

;;;; Record Padding Policy Tests

(test record-padding-policy-nil
  "Test no padding policy"
  (let ((boomer:*record-padding-policy* nil))
    ;; With nil policy, no extra padding should be added
    (is (null boomer:*record-padding-policy*)
        "Nil padding policy should be nil")))

(test record-padding-policy-block
  "Test block padding policy"
  (let ((boomer:*record-padding-policy* :block-256))
    (is (eql boomer:*record-padding-policy* :block-256)
        "Block-256 padding policy should be set")))

;;;; Alert Record Tests

(test alert-level-constants
  "Verify alert level constants"
  (is (= boomer::+alert-level-warning+ 1))
  (is (= boomer::+alert-level-fatal+ 2)))

(test alert-description-constants
  "Verify important alert description constants"
  (is (zerop boomer:+alert-close-notify+))
  (is (= boomer:+alert-unexpected-message+ 10))
  (is (= boomer:+alert-bad-record-mac+ 20))
  (is (= boomer:+alert-handshake-failure+ 40))
  (is (= boomer:+alert-bad-certificate+ 42))
  (is (= boomer:+alert-certificate-expired+ 45))
  (is (= boomer:+alert-unknown-ca+ 48))
  (is (= boomer:+alert-decode-error+ 50)))

;;;; Handshake Record Tests

(test handshake-type-constants
  "Verify handshake message type constants"
  (is (= boomer::+handshake-client-hello+ 1))
  (is (= boomer::+handshake-server-hello+ 2))
  (is (= boomer::+handshake-new-session-ticket+ 4))
  (is (= boomer::+handshake-encrypted-extensions+ 8))
  (is (= boomer::+handshake-certificate+ 11))
  (is (= boomer::+handshake-certificate-request+ 13))
  (is (= boomer::+handshake-certificate-verify+ 15))
  (is (= boomer::+handshake-finished+ 20))
  (is (= boomer::+handshake-key-update+ 24)))

;;;; Test Runner

;;;; Handing a finished connection to an adopted record layer

;;; Nothing below encrypts or decrypts anything.  The AEAD ciphers exist only so
;;; the handover has live ones to carry across, and no sequence number is ever
;;; advanced or read.

(defun handover-cipher (fill)
  "An AEAD cipher with distinctive key and IV octets, for identity only."
  (boomer::make-aead boomer:+tls-aes-128-gcm-sha256+
                       (boomer::make-octet-vector 16 :initial-element fill)
                       (boomer::make-octet-vector 12 :initial-element (1+ fill))))

(defun make-handover-stream (payload consumed
                             &optional (transport
                                        (flexi-streams:make-in-memory-output-stream)))
  "A blocking TLS stream holding PAYLOAD as decrypted input, of which the
   application has already read the first CONSUMED octets.  The prefix is read
   through the ordinary blocking path so the input position ends up where a real
   application would have left it.

   TRANSPORT is what the stream and, after a handover, the record layer write
   to; a caller passes one in when what it needs to watch is the transport."
  (let* ((stream (make-instance 'boomer::tls-client-stream :stream transport))
         (layer (boomer::make-record-layer transport)))
    (setf (boomer::record-layer-read-cipher layer) (handover-cipher 1)
          (boomer::record-layer-write-cipher layer) (handover-cipher 3)
          (boomer::record-layer-cipher-suite layer) boomer:+tls-aes-128-gcm-sha256+)
    (setf (boomer::tls-stream-record-layer stream) layer
          (boomer::tls-stream-input-buffer stream) (copy-seq payload)
          (boomer::tls-stream-input-position stream) 0)
    (dotimes (i consumed) (read-byte stream))
    stream))

(defun handover-drain (layer)
  "Everything LAYER is currently holding as inbound plaintext, as one vector."
  (let ((out (boomer::make-octet-vector
              (boomer::record-layer-plaintext-available layer))))
    (boomer::record-layer-take-plaintext layer out)
    out))

(test handover-moves-unread-plaintext-to-record-layer
  "Adoption carries the unread tail of the stream's input buffer and no more."
  (let* ((payload (boomer::octet-vector 10 11 12 13 14 15 16 17))
         (consumed 3)
         (tail (subseq payload consumed))
         (stream (make-handover-stream payload consumed)))
    (is (= (- (length payload) consumed)
           (boomer::tls-stream-buffer-remaining stream))
        "The fixture should leave exactly the tail unread on the stream")
    (let ((layer (boomer::adopt-record-layer-from-tls-stream stream)))
      (is (zerop (boomer::tls-stream-buffer-remaining stream))
          "The stream should hold no inbound plaintext once it has been moved")
      (is (= (length tail) (boomer::record-layer-plaintext-available layer))
          "The layer should hold exactly the octets the application had not read")
      ;; Take the tail in two bites so the cursor has to advance between them.
      (let ((out (boomer::make-octet-vector (length tail))))
        (is (= 2 (boomer::record-layer-take-plaintext layer out :end 2))
            "A bounded take should write only as many octets as it was given room for")
        (is (= (- (length tail) 2)
               (boomer::record-layer-plaintext-available layer))
            "The cursor should advance past what was taken")
        (is (= (- (length tail) 2)
               (boomer::record-layer-take-plaintext layer out :start 2))
            "The rest of the tail should follow")
        (is (equalp tail out)
            "Octets should arrive in order, none lost and none repeated")
        (is (zerop (boomer::record-layer-plaintext-available layer))
            "The layer should be empty once the tail has been taken")
        (is (null (boomer::record-layer-in-plaintext layer))
            "A drained layer should release the vector rather than hold an empty one")
        (is (zerop (boomer::record-layer-take-plaintext layer out))
            "A drained layer should yield nothing rather than repeat itself")))))

(test handover-tail-check-rejects-both-mistakes
  "The tail comparison tells a correct handover from either way of botching it.
   Dropping the leftover loses the tail; carrying the whole input buffer across
   replays octets the application already read.  Both are checked here against
   the same comparison the test above passes, so passing it means something."
  (let* ((payload (boomer::octet-vector 10 11 12 13 14 15 16 17))
         (consumed 3)
         (tail (subseq payload consumed)))
    (flet ((adopted (&rest keys)
             (apply #'boomer::adopt-record-layer
                    (flexi-streams:make-in-memory-output-stream)
                    :read-cipher (handover-cipher 1)
                    :write-cipher (handover-cipher 3)
                    keys)))
      (let ((dropped (handover-drain (adopted :in-plaintext nil))))
        (is (not (equalp tail dropped))
            "Dropping the leftover should not satisfy the tail check")
        (is (zerop (length dropped))
            "Dropping the leftover loses every octet the application had not read"))
      (let ((whole (handover-drain (adopted :in-plaintext payload
                                            :in-plaintext-start 0))))
        (is (not (equalp tail whole))
            "Carrying the whole input buffer should not satisfy the tail check")
        (is (equalp payload whole)
            "Carrying the whole input buffer replays the already-read prefix"))
      (let ((moved (handover-drain (adopted :in-plaintext payload
                                            :in-plaintext-start consumed))))
        (is (equalp tail moved)
            "Only the tail from the input position satisfies the check")))))

;;;; Reading a record while plaintext is still held

(defun record-octets (content-type body)
  "One whole TLS record as it appears on the wire: five header octets and BODY."
  (let ((wire (boomer::make-octet-vector (+ 5 (length body)))))
    (setf (aref wire 0) content-type
          (aref wire 1) 3
          (aref wire 2) 3
          (aref wire 3) (ldb (byte 8 8) (length body))
          (aref wire 4) (ldb (byte 8 0) (length body)))
    (replace wire body :start1 5)
    wire))

(defun record-on-the-wire (content-type body)
  "An input stream carrying one whole unencrypted TLS record."
  (flexi-streams:make-in-memory-input-stream (record-octets content-type body)))

(test record-read-refuses-a-record-while-plaintext-is-held
  "Asking for a record while the layer still holds decrypted octets is refused.

   A caller drains what the layer is holding before it asks the transport for
   more.  Forgetting to used to cost nothing visible: it reorders the stream,
   and the octets arrive looking like the peer sent them that way round, which
   is not something the caller can debug from what it sees.  Both directions of
   the refusal are checked here, because a guard nobody
   has watched go red is not a guard: a layer holding nothing reads through as
   it always has, and a layer holding something refuses and keeps the record for
   afterwards."
  (let ((body (boomer::octet-vector 1 2 3)))
    ;; Holding nothing: the read goes through to the transport.
    (let ((layer (boomer::make-record-layer
                  (record-on-the-wire boomer::+content-type-handshake+ body))))
      (multiple-value-bind (content-type fragment) (boomer::record-layer-read layer)
        (is (= boomer::+content-type-handshake+ content-type)
            "A layer holding no plaintext should read the record it was sent")
        (is (equalp body fragment)
            "and hand back the octets that record carried")))
    ;; Holding something: the same call refuses, and says how much is waiting.
    (let ((layer (boomer::make-record-layer
                  (record-on-the-wire boomer::+content-type-handshake+ body)))
          (held (boomer::octet-vector 9 9)))
      (setf (boomer::record-layer-in-plaintext layer) held)
      (signals boomer::tls-plaintext-pending
        (boomer::record-layer-read layer))
      (is (= 2 (handler-case (progn (boomer::record-layer-read layer) nil)
                 (boomer::tls-plaintext-pending (condition)
                   (boomer::tls-plaintext-pending-available condition))))
          "The refusal should be specific enough to handle on its own and should
           name how many octets are waiting")
      (let ((sink (boomer::make-octet-vector 2)))
        (boomer::record-layer-take-plaintext layer sink)
        (is (equalp held sink)
            "The held octets should come out first, which is the ordering the
             refusal exists to keep"))
      (multiple-value-bind (content-type fragment) (boomer::record-layer-read layer)
        (is (= boomer::+content-type-handshake+ content-type)
            "The record was held back rather than lost")
        (is (equalp body fragment)
            "and arrives intact once the plaintext in front of it is taken")))))

;;;; Handing records to a transport that takes them a few octets at a time

;;; Nothing below decrypts anything, and nothing builds a second cipher from the
;;; same key and IV.  Each record's ciphertext is produced exactly once; what is
;;; checked is that the same octets come back out of the layer afterwards.

(defun outbound-cipher ()
  "A live AEAD cipher for the outbound tests.  Key and IV are fixed so runs are
   reproducible; nothing here decrypts, so no peer needs them."
  (boomer::make-aead boomer:+tls-aes-128-gcm-sha256+
                       (boomer::make-octet-vector 16 :initial-element 7)
                       (boomer::make-octet-vector 12 :initial-element 9)))

(defun outbound-layer (cipher &key (max-send-fragment 16))
  "A record layer with no stream at all.  Passing NIL where the stream goes is
   part of the point: this path hands out octets and must never reach for a
   transport of its own."
  (let ((layer (boomer::make-record-layer nil :max-send-fragment max-send-fragment)))
    (setf (boomer::record-layer-write-cipher layer) cipher
          (boomer::record-layer-cipher-suite layer) boomer:+tls-aes-128-gcm-sha256+)
    layer))

(defun counting-payload (size)
  "SIZE octets that all differ from their neighbours, so a span taken from the
   wrong place is visible rather than plausible."
  (let ((payload (boomer::make-octet-vector size)))
    (dotimes (i size payload)
      (setf (aref payload i) (mod i 251)))))

(defun outbound-sequence-number (layer)
  "How many records LAYER's write cipher has encrypted."
  (boomer::aead-cipher-sequence-number (boomer::record-layer-write-cipher layer)))

(defun drain-outbound (layer accept)
  "Run LAYER's outbound path to exhaustion against a transport that takes at
   most ACCEPT octets each time round.  Returns every octet the transport
   received, in order, and the list of records the layer framed."
  (let ((received (make-array 0 :element-type '(unsigned-byte 8)
                                :adjustable t :fill-pointer 0))
        (records '()))
    (loop
      (multiple-value-bind (record start end) (boomer::record-layer-pending-output layer)
        (when (null record)
          (return))
        (unless (eq record (first records))
          (push record records))
        (let ((taken (min accept (- end start))))
          (loop for i from start below (+ start taken)
                do (vector-push-extend (aref record i) received))
          (boomer::record-layer-ack-output layer taken))))
    (values (coerce received '(simple-array (unsigned-byte 8) (*)))
            (nreverse records))))

(test outbound-record-resumes-from-the-ciphertext-it-already-produced
  "A part-sent record continues octet for octet out of the ciphertext already
   framed, and the write sequence number advances exactly once for that record.

   Resuming any other way means encrypting the fragment a second time.  That
   either reuses the nonce the first attempt spent, which costs confidentiality
   outright rather than just the connection, or spends the next one and leaves
   the peer counting behind us.  Nothing here encrypts a fragment twice: what is
   shown is that the span offered after a partial acknowledgement is the tail of
   the same vector, and that the counter stands still while it is handed out."
  (let* ((cipher (outbound-cipher))
         (layer (outbound-layer cipher :max-send-fragment 16))
         (payload (counting-payload 16)))
    (is (null (boomer::record-layer-stream layer))
        "This path works for a caller that has no stream to give the layer")
    (is (zerop (outbound-sequence-number layer))
        "A fresh cipher has spent no sequence number yet")
    (is (= 16 (boomer::record-layer-submit-plaintext
               layer boomer::+content-type-application-data+ payload))
        "Submitting should stage every octet it was given")
    (is (zerop (outbound-sequence-number layer))
        "Submitting stages plaintext and encrypts nothing")
    (multiple-value-bind (record start end) (boomer::record-layer-pending-output layer)
      (is (not (null record))
          "The layer should offer the record it framed")
      (is (= 0 start)
          "A freshly framed record starts at its first octet")
      (is (= (length record) end)
          "and runs to its last")
      (is (= 1 (outbound-sequence-number layer))
          "Framing one record costs exactly one sequence number")
      (is (= boomer::+content-type-application-data+ (aref record 0))
          "An encrypted record goes out under the application_data outer type")
      (is (= (- end 5) (+ (ash (aref record 3) 8) (aref record 4)))
          "and its header declares the body length that follows it")
      (let ((framed (copy-seq record)))
        ;; The transport takes seven octets this time round and no more.
        (is (= (- end 7) (boomer::record-layer-ack-output layer 7))
            "The rest of the record should still be outstanding")
        (is (= 1 (outbound-sequence-number layer))
            "Acknowledging part of a record must not encrypt anything")
        (multiple-value-bind (again from to) (boomer::record-layer-pending-output layer)
          (is (eq record again)
              "The resumed record should be the very vector already produced")
          (is (= 7 from)
              "and should pick up where the transport stopped, not start again")
          (is (= end to)
              "and still end where it ended")
          (is (= 1 (outbound-sequence-number layer))
              "Resuming must not advance the write sequence number")
          (is (equalp (subseq framed 7) (subseq again from to))
              "The resumed span should continue the same ciphertext"))
        ;; Finish the record, then check what the transport saw end to end.
        (let ((received (concatenate '(vector (unsigned-byte 8))
                                     (subseq framed 0 7)
                                     (drain-outbound layer 5))))
          (is (equalp framed received)
              "Across the short writes the transport should receive the record
               exactly once, in order, with nothing repeated and nothing skipped")
          (is (= 1 (outbound-sequence-number layer))
              "and the whole record should have cost one sequence number")
          (is (not (boomer::record-layer-output-pending-p layer))
              "A fully acknowledged submission leaves nothing pending")
          (is (null (boomer::record-layer-out-source layer))
              "and the layer lets go of the caller's buffer"))))))

(test outbound-submission-is-fragmented-one-record-per-sequence-number
  "A submission larger than the fragment limit goes out as several records, each
   costing one sequence number, and a stingy transport receives all of them
   whole and in order."
  (let* ((cipher (outbound-cipher))
         (layer (outbound-layer cipher :max-send-fragment 16))
         (payload (counting-payload 40)))
    (boomer::record-layer-submit-plaintext
     layer boomer::+content-type-application-data+ payload)
    (multiple-value-bind (received records) (drain-outbound layer 3)
      (is (= 3 (length records))
          "Forty octets at sixteen to a record makes three records")
      (is (= 3 (outbound-sequence-number layer))
          "and three records cost three sequence numbers, one each")
      (dolist (record records)
        (is (= boomer::+content-type-application-data+ (aref record 0))
            "Every encrypted record goes out under the application_data type")
        (is (= (- (length record) 5) (+ (ash (aref record 3) 8) (aref record 4)))
            "and declares the body length that follows its header"))
      (is (equalp (apply #'concatenate '(vector (unsigned-byte 8)) records)
                  received)
          "The transport should receive exactly the records the layer framed")
      (is (not (boomer::record-layer-output-pending-p layer))
          "and the layer should be idle once they have all been acknowledged"))))

(test outbound-submit-refuses-to-replace-a-draining-submission
  "A second submission is refused while the first is still draining, at both
   points where one could turn up: before any record has been framed, and with a
   record half way out to the transport.  Taking it would drop octets the peer
   is already owed, in the middle of a record it has begun receiving, and the
   layer has no way to tell the peer that the rest is not coming."
  (let* ((cipher (outbound-cipher))
         (layer (outbound-layer cipher :max-send-fragment 16))
         (staged (counting-payload 40))
         (other (counting-payload 8)))
    (is (= 40 (boomer::record-layer-submit-plaintext
               layer boomer::+content-type-application-data+ staged)))
    (signals boomer::tls-output-in-flight
      (boomer::record-layer-submit-plaintext
       layer boomer::+content-type-application-data+ other))
    (let ((acked (multiple-value-bind (record start end)
                     (boomer::record-layer-pending-output layer)
                   (declare (ignore record start))
                   (let ((half (floor end 2)))
                     (is (plusp (boomer::record-layer-ack-output layer half))
                         "Half a record out leaves the other half outstanding")
                     half))))
      (signals boomer::tls-output-in-flight
        (boomer::record-layer-submit-plaintext
         layer boomer::+content-type-application-data+ other))
      (multiple-value-bind (received records) (drain-outbound layer 64)
        (is (= 3 (length records))
            "The refusals should leave the staged submission exactly as it was")
        (is (= 3 (outbound-sequence-number layer))
            "and should cost no extra sequence number")
        (is (= (- (reduce #'+ records :key #'length) acked) (length received))
            "The transport receives the rest of the part-sent record and both of
             the records after it, and nothing twice")))
    (is (= 8 (boomer::record-layer-submit-plaintext
              layer boomer::+content-type-application-data+ other))
        "A drained layer takes the next submission")))

(test outbound-acknowledgement-past-the-end-of-the-span-is-refused
  "An acknowledgement bigger than what was handed out is refused rather than
   believed, and a refused one leaves the cursor where it was.  This cursor is
   the only thing that decides where a resumed record continues from, so a count
   that runs past the end skips ciphertext the peer needs and one that falls
   short repeats octets it has already had."
  (let* ((cipher (outbound-cipher))
         (layer (outbound-layer cipher :max-send-fragment 16))
         (payload (counting-payload 16)))
    (signals boomer::tls-output-ack-overrun
      (boomer::record-layer-ack-output layer 1))
    (is (zerop (boomer::record-layer-ack-output layer 0))
        "Acknowledging nothing when nothing is outstanding is not an error")
    (signals type-error
      (boomer::record-layer-ack-output layer -1))
    (boomer::record-layer-submit-plaintext
     layer boomer::+content-type-application-data+ payload)
    (multiple-value-bind (record start end) (boomer::record-layer-pending-output layer)
      (declare (ignore record start))
      (signals boomer::tls-output-ack-overrun
        (boomer::record-layer-ack-output layer (1+ end)))
      (is (= end (boomer::record-layer-ack-output layer 0))
          "A refused acknowledgement should not have moved the cursor")
      (is (= (- end 4) (boomer::record-layer-ack-output layer 4))
          "A count within the span advances it")
      (signals boomer::tls-output-ack-overrun
        (boomer::record-layer-ack-output layer (- end 3)))
      (is (= (- end 4) (boomer::record-layer-ack-output layer 0))
          "and the cursor still stands where the transport left it")
      (multiple-value-bind (again from to) (boomer::record-layer-pending-output layer)
        (declare (ignore again to))
        (is (= 4 from)
            "so the record resumes from the last count the layer believed")))))

(test outbound-records-without-a-cipher-carry-their-own-content-type
  "Before keys are installed a framed record goes out in the clear under the
   content type it was submitted with, which is what the handshake needs."
  (let ((layer (boomer::make-record-layer nil :max-send-fragment 4))
        (payload (counting-payload 6)))
    (boomer::record-layer-submit-plaintext
     layer boomer::+content-type-handshake+ payload)
    (multiple-value-bind (received records) (drain-outbound layer 2)
      (is (= 2 (length records))
          "Six octets at four to a record makes two records")
      (dolist (record records)
        (is (= boomer::+content-type-handshake+ (aref record 0))
            "An unencrypted record carries the submitted content type itself"))
      (is (equalp payload
                  (concatenate '(vector (unsigned-byte 8))
                               (subseq (first records) 5)
                               (subseq (second records) 5)))
          "and the bodies are the submitted octets, split at the fragment limit")
      (is (= 16 (length received))
          "Two headers and six octets of payload reach the transport"))))

;;;; Taking records from a transport that hands them over in pieces

;;; The layer is handed octets and is never given anything to read from, so
;;; every layer below is built on NIL where the stream goes.

(defun inbound-cipher ()
  "An AEAD cipher for the fed inbound tests.  Two are made from the same key and
   IV, one to produce the fixture records and one for the layer to read them
   with, which is what the two ends of a connection hold.  No nonce encrypts
   twice: each fixture record is encrypted once, by the sender object, and the
   layer's object only ever decrypts."
  (boomer::make-aead boomer:+tls-aes-128-gcm-sha256+
                       (boomer::make-octet-vector 16 :initial-element 5)
                       (boomer::make-octet-vector 12 :initial-element 11)))

(defun inbound-layer (&key read-cipher)
  "A record layer with no stream at all, ready to be fed ciphertext."
  (let ((layer (boomer::make-record-layer nil)))
    (when read-cipher
      (setf (boomer::record-layer-read-cipher layer) read-cipher
            (boomer::record-layer-cipher-suite layer)
            boomer:+tls-aes-128-gcm-sha256+))
    layer))

(defun feed-record (layer wire chunk)
  "Offer WIRE to LAYER at most CHUNK octets at a time, re-offering whatever it
   declines, and stop as soon as it takes nothing from an offer that had octets
   in it.  Returns how many octets it took altogether."
  (let ((at 0))
    (loop while (< at (length wire))
          do (let ((taken (boomer::record-layer-feed-ciphertext
                           layer wire
                           :start at :end (min (length wire) (+ at chunk)))))
               (when (zerop taken) (return))
               (incf at taken)))
    at))

(defun taken-message (layer)
  "The body of the finished record LAYER holds that is not application data, or
   NIL when it holds none."
  (nth-value 1 (boomer::record-layer-take-message layer)))

(defun forget-inbound-progress (layer &key (header t) (body t))
  "Throw away what LAYER has read of the record it is part way through, which is
   what a reader whose place lives on the stack loses at every suspension.  The
   controls below use it to show what the inbound cursors are buying."
  (when header
    (setf (boomer::record-layer-in-phase layer) :idle
          (boomer::record-layer-in-header layer) 0
          (boomer::record-layer-in-header-seen layer) 0))
  (when body
    (setf (boomer::record-layer-in-body-filled layer) 0))
  layer)

(test inbound-record-fed-one-octet-at-a-time-matches-a-single-feed
  "The same record delivered one octet per call and delivered whole produce the
   same result.  Where the transport happened to cut the octets is not something
   the peer chose, and it must not change what the reader sees.

   The control is the reader this path exists to replace.  Clearing the inbound
   cursors after every octet is what a reader whose place lives on the stack
   loses at each suspension, and the comparison the split feed passes rejects
   it: five separate first octets never add up to a header, so nothing arrives
   at all."
  (let* ((body (counting-payload 23))
         (wire (record-octets boomer::+content-type-handshake+ body)))
    (let ((layer (inbound-layer)))
      (is (null (boomer::record-layer-stream layer))
          "This path serves a caller that has no stream to give the layer")
      (is (= 5 (boomer::record-layer-input-wanted layer))
          "An idle layer wants a header before anything else")
      (is (= (length wire) (boomer::record-layer-feed-ciphertext layer wire))
          "A whole record offered in one call is taken in one call")
      (is (equalp body (taken-message layer))
          "and its body arrives intact"))
    (let ((layer (inbound-layer)))
      (is (= (length wire) (feed-record layer wire 1))
          "The same record offered an octet at a time is taken an octet at a time")
      (is (not (boomer::record-layer-input-pending-p layer))
          "and the layer is between records once the last octet is in")
      (is (equalp body (taken-message layer))
          "and the body is the same as when the record arrived whole"))
    (let ((layer (inbound-layer)))
      (dotimes (i (length wire))
        (boomer::record-layer-feed-ciphertext layer wire :start i :end (1+ i))
        (forget-inbound-progress layer))
      (let ((lost (taken-message layer)))
        (is (not (equalp body lost))
            "Losing the cursors between calls should not satisfy the comparison")
        (is (null lost)
            "and it loses the record outright rather than delivering it late")))))

(test inbound-record-split-across-the-header-boundary-resumes
  "A record cut anywhere, the boundary between its header and its body
   included, arrives whole.  That boundary is the case the inbound cursors exist
   for: a header is five octets and a transport has no reason to deliver them
   together, so the part already read has to wait somewhere that outlives the
   call.  Every cut point in the record is tried against the same comparison,
   and the layer is asked at each one how much it still wants, because a caller
   sizing its next read has nothing else to go on.

   The control keeps the header progress and clears the body cursor at the cut,
   which is what a layer that tracked only half its place would do.  The
   comparison rejects it."
  (let* ((body (counting-payload 9))
         (wire (record-octets boomer::+content-type-handshake+ body)))
    (loop for cut from 1 below (length wire)
          do (let ((layer (inbound-layer)))
               (is (= cut (boomer::record-layer-feed-ciphertext
                           layer wire :start 0 :end cut))
                   "The layer should take the whole of the first piece")
               (is (boomer::record-layer-input-pending-p layer)
                   "and should know it is part way through a record")
               (is (= (if (< cut 5) (- 5 cut) (- (length wire) cut))
                      (boomer::record-layer-input-wanted layer))
                   "and should say what would finish the unit it is on, which is
                    the header until five octets are in and the body after")
               (is (= (- (length wire) cut)
                      (boomer::record-layer-feed-ciphertext
                       layer wire :start cut :end (length wire)))
                   "It should then take the rest")
               (is (equalp body (taken-message layer))
                   "and hand over the record the two pieces make up")))
    (let ((layer (inbound-layer))
          (cut 7))
      (boomer::record-layer-feed-ciphertext layer wire :start 0 :end cut)
      (forget-inbound-progress layer :header nil)
      (boomer::record-layer-feed-ciphertext layer wire :start cut :end (length wire))
      (is (null (taken-message layer))
          "Losing the body cursor at the cut should not satisfy the comparison"))))

(test inbound-end-of-file-is-told-apart-from-no-octets-right-now
  "A hand-over of no octets and a closed transport are different facts, and the
   layer keeps them apart.

   On a blocking stream they are the same thing, because a read that came back
   with nothing has already waited; READ-EXACT-BYTES is right to end there.
   Nothing waits on this path.  An empty hand-over means only that the transport
   had nothing at that instant, which is the commonest answer a non-blocking
   transport gives, and reading it as a close would end healthy connections at
   random.

   The same two questions are put to the layer in both states, and the last
   block applies the conflation at exactly the point the empty hand-overs
   happened, so the difference is shown rather than asserted."
  (let* ((body (counting-payload 6))
         (wire (record-octets boomer::+content-type-handshake+ body))
         (empty (boomer::make-octet-vector 0)))
    (let ((layer (inbound-layer)))
      (boomer::record-layer-feed-ciphertext layer wire :start 0 :end 3)
      (dotimes (i 4)
        (is (zerop (boomer::record-layer-feed-ciphertext layer empty))
            "A hand-over of no octets takes nothing")
        (is (zerop (boomer::record-layer-feed-ciphertext layer wire :start 3 :end 3))
            "and an empty span of a full buffer says the same thing"))
      (is (not (boomer::record-layer-transport-eof-p layer))
          "None of that says the transport is finished")
      (is (= 2 (boomer::record-layer-input-wanted layer))
          "and the layer is still waiting on the rest of the header")
      (boomer::record-layer-feed-ciphertext layer wire :start 3 :end (length wire))
      (is (equalp body (taken-message layer))
          "so the record arrives once the octets do"))
    (let ((layer (inbound-layer)))
      (boomer::record-layer-feed-ciphertext layer wire :start 0 :end 3)
      (is (not (boomer::record-layer-transport-eof-p layer))
          "The same layer, in the same place in the same record")
      (signals boomer:tls-decode-error
        (boomer::record-layer-note-transport-eof layer))
      (is (boomer::record-layer-transport-eof-p layer)
          "now holds the fact the empty hand-overs never established")
      (is (zerop (boomer::record-layer-input-wanted layer))
          "The layer asks for nothing more once the transport is gone")
      (signals simple-error
        (boomer::record-layer-feed-ciphertext layer wire :start 3 :end (length wire)))
      (is (null (taken-message layer))
          "and a truncated record is not delivered as though it were whole"))
    (let ((layer (inbound-layer)))
      (boomer::record-layer-feed-ciphertext layer wire)
      (boomer::record-layer-note-transport-eof layer)
      (is (boomer::record-layer-transport-eof-p layer)
          "A close between records is noted and is not an error")
      (is (equalp body (taken-message layer))
          "and the record that had already arrived is still there to take"))
    (let ((layer (inbound-layer)))
      (boomer::record-layer-feed-ciphertext layer wire :start 0 :end 3)
      (handler-case (boomer::record-layer-note-transport-eof layer)
        (boomer:tls-decode-error () nil))
      (is (not (equalp body
                       (handler-case
                           (progn (boomer::record-layer-feed-ciphertext
                                   layer wire :start 3 :end (length wire))
                                  (taken-message layer))
                         (error () nil))))
          "Treating those empty hand-overs as a close costs the record, which is
           what the two questions above are there to tell apart"))))

(test inbound-records-that-are-not-application-data-stay-out-of-the-byte-stream
  "The data phase still carries alerts and post-handshake messages such as
   NewSessionTicket and KeyUpdate, and those come out separately from the
   application's octets.

   Splicing a ticket into the byte stream would hand the application octets it
   has no way to tell from payload, and the damage would be silent.  What the
   application takes is therefore compared both with the payload and with what
   it would have taken had the ticket been mixed in, so the comparison rejects
   the failure as well as accepting the success.

   This is also where the decrypt path is exercised, one record at a time
   through it.  Nothing is encrypted twice: each fixture record is produced once
   by the sender cipher, and the layer's cipher only decrypts."
  (let* ((sender (inbound-cipher))
         (layer (inbound-layer :read-cipher (inbound-cipher)))
         (payload (counting-payload 12))
         (ticket (boomer::octet-vector 4 0 0 3 7 8 9))
         (app-wire (record-octets
                    boomer::+content-type-application-data+
                    (boomer::tls13-encrypt-record
                     sender boomer::+content-type-application-data+ payload)))
         (ticket-wire (record-octets
                       boomer::+content-type-application-data+
                       (boomer::tls13-encrypt-record
                        sender boomer::+content-type-handshake+ ticket))))
    (is (= (length app-wire) (feed-record layer app-wire 1))
        "An encrypted record dribbling in an octet at a time is taken whole")
    (is (= (length payload) (boomer::record-layer-plaintext-available layer))
        "and what a reader can take is the decrypted payload")
    (is (not (boomer::record-layer-message-available-p layer))
        "Application data is not surfaced as a message")
    (is (zerop (boomer::record-layer-feed-ciphertext layer ticket-wire))
        "The layer takes nothing while it still holds a finished result, rather
         than making room by overwriting one")
    (let ((taken (handover-drain layer)))
      (is (equalp payload taken)
          "The application takes the payload the peer sent")
      (is (not (equalp (concatenate '(vector (unsigned-byte 8)) payload ticket)
                       taken))
          "and not the payload with the ticket spliced onto it, which is what
           one plaintext buffer for every content type would have produced"))
    (is (= (length ticket-wire) (feed-record layer ticket-wire 1))
        "With the payload taken the next record goes in")
    (is (zerop (boomer::record-layer-plaintext-available layer))
        "It adds nothing to the application's byte stream")
    (is (boomer::record-layer-message-available-p layer)
        "and waits as a message instead")
    (multiple-value-bind (content-type message)
        (boomer::record-layer-take-message layer)
      (is (= boomer::+content-type-handshake+ content-type)
          "reported under the inner content type the record actually carried")
      (is (equalp ticket message)
          "with its octets intact"))
    (is (not (boomer::record-layer-message-available-p layer))
        "and taking it leaves the layer ready for the next record")))

;;;; Ownership of the connection after the handover

;;; Adoption passes the stream's AEAD ciphers and its transport across by
;;; reference, so an unmarked stream would go on holding accessors for state it
;;; no longer owns: a further write advances a sequence number the layer is also
;;; advancing, and a close ends a connection that is still in use.  What follows
;;; checks that the stream stops acting on either, and, as the control that
;;; makes those checks mean something, that a stream which has not been through
;;; a handover still does all of it.

(defclass handover-probe-transport
    (trivial-gray-streams:fundamental-binary-output-stream)
  ((sink :initform (flexi-streams:make-in-memory-output-stream)
         :reader probe-sink)
   (closed :initform nil :accessor probe-closed-p))
  (:documentation "A transport that keeps what was written to it and remembers
   whether anyone closed it."))

(defmethod trivial-gray-streams:stream-write-byte
    ((transport handover-probe-transport) byte)
  (write-byte byte (probe-sink transport)))

(defmethod trivial-gray-streams:stream-write-sequence
    ((transport handover-probe-transport) sequence start end &key)
  (write-sequence sequence (probe-sink transport) :start start :end end)
  sequence)

(defmethod close ((transport handover-probe-transport) &key abort)
  (declare (ignore abort))
  (setf (probe-closed-p transport) t))

(defun probe-octets (transport)
  "Everything written to TRANSPORT so far, as one vector."
  (flexi-streams:get-output-stream-sequence (probe-sink transport)))

(test spent-stream-refuses-every-input-and-output-entry-point
  "A stream whose ciphers and transport have gone to a record layer refuses to
   read, to write and to flush, and says which call it refused.

   Each entry point is asked separately and any other error is reported as
   itself rather than as a refusal, so removing the guard shows up as one red
   per entry point instead of as the first one blowing up and hiding the rest."
  (let* ((stream (make-handover-stream (boomer::octet-vector 1 2 3 4) 0))
         (layer (boomer::adopt-record-layer-from-tls-stream stream)))
    (is (boomer::record-layer-p layer)
        "The handover should produce a layer")
    (is (boomer::tls-stream-spent-p stream)
        "and should leave the stream spent")
    (loop for (entry . call) in
          (list (cons "reading a byte" (lambda () (read-byte stream)))
                (cons "reading a sequence"
                      (lambda () (read-sequence (boomer::make-octet-vector 4)
                                                stream)))
                (cons "writing a byte" (lambda () (write-byte 65 stream)))
                (cons "writing a sequence"
                      (lambda () (write-sequence (boomer::octet-vector 65 66)
                                                 stream)))
                (cons "flushing output" (lambda () (force-output stream)))
                (cons "finishing output" (lambda () (finish-output stream))))
          do (multiple-value-bind (outcome report)
                 (handler-case (progn (funcall call) (values :allowed nil))
                   (boomer::tls-stream-spent (refusal)
                     (values :refused (princ-to-string refusal)))
                   (error (other)
                     (values :some-other-error (princ-to-string other))))
               (is (eq :refused outcome)
                   "~A on a spent stream should signal TLS-STREAM-SPENT, ~
                    and instead gave ~A~@[: ~A~]"
                   entry outcome report)))
    ;; The refusal is specific enough to act on, rather than something a caller
    ;; has to recognise by reading the message.  Asked so that a stream which
    ;; does not refuse at all fails here too, rather than skipping the check.
    (is (eq :named
            (handler-case (progn (read-byte stream) :not-refused)
              (boomer::tls-stream-spent (refusal)
                (if (and (typep refusal 'boomer:tls-error)
                         (search "reading a byte" (princ-to-string refusal)))
                    :named
                    :unnamed))))
        "The refusal reports under the library's own condition hierarchy and ~
         names the entry point it refused")))

(test unadopted-stream-serves-every-input-and-output-entry-point
  "The control for the refusals above.  A stream that has not been handed over
   reads, writes and flushes as it always did, so a refusal is a statement about
   this stream rather than about every stream."
  (let* ((payload (boomer::octet-vector 1 2 3 4 5 6))
         (stream (make-handover-stream payload 0)))
    (is (not (boomer::tls-stream-spent-p stream))
        "A stream that has not been handed over is not spent")
    (is (= 1 (read-byte stream))
        "It reads a byte")
    (let ((taken (boomer::make-octet-vector 3)))
      (is (= 3 (read-sequence taken stream))
          "It reads a sequence")
      (is (equalp (boomer::octet-vector 2 3 4) taken)
          "and hands back the octets the peer sent, in order"))
    (is (= 65 (write-byte 65 stream))
        "It takes a byte")
    (write-sequence (boomer::octet-vector 66 67) stream)
    (is (= 3 (boomer::tls-stream-output-position stream))
        "It takes a sequence, and holds what it was given")
    (finish-output stream)
    (is (zerop (boomer::tls-stream-output-position stream))
        "and a flush puts the held octets through the record layer")))

(test closing-spent-stream-leaves-the-transport-to-the-layer
  "Closing a spent stream shuts down the stream object and leaves the connection
   alone, because the transport belongs to the layer that took it."
  (let* ((transport (make-instance 'handover-probe-transport))
         (stream (make-handover-stream (boomer::octet-vector 7 8 9) 0 transport))
         (layer (boomer::adopt-record-layer-from-tls-stream stream)))
    (close stream)
    (is (boomer::tls-stream-closed-p stream)
        "The stream object closes")
    (is (not (probe-closed-p transport))
        "without closing the transport it no longer owns")
    (boomer::record-layer-write-application-data
     layer (boomer::octet-vector 10 11 12))
    (is (plusp (length (probe-octets transport)))
        "and the layer can still put a record on the wire afterwards")))

(test closing-unadopted-stream-closes-the-transport
  "The control for the check above.  A stream that still owns its transport does
   close it, so leaving it open is something a spent stream does and not
   something CLOSE never got round to."
  (let* ((transport (make-instance 'handover-probe-transport))
         (stream (make-handover-stream (boomer::octet-vector 7 8 9) 0 transport)))
    (close stream)
    (is (probe-closed-p transport)
        "A stream that owns its transport closes it")))

(test failed-handover-leaves-the-stream-unspent-and-usable
  "A handover either produces a layer or leaves the stream owning everything it
   started with.  There is no state in between, because a stream marked spent
   with nothing having taken the connection is a connection nobody owns."
  ;; Refused before anything moves: the caller tried to supply the plaintext.
  (let* ((payload (boomer::octet-vector 20 21 22 23))
         (stream (make-handover-stream payload 0)))
    (signals error
      (boomer::adopt-record-layer-from-tls-stream stream :in-plaintext payload))
    (is (not (boomer::tls-stream-spent-p stream))
        "A refused handover leaves the stream unspent")
    (is (= 4 (boomer::tls-stream-buffer-remaining stream))
        "with its inbound plaintext untouched")
    (is (= 20 (read-byte stream))
        "and a reader picks up where it left off"))
  ;; Refused partway, after the plaintext has been taken off the stream: the
  ;; ciphers the layer requires are not there.
  (let* ((payload (boomer::octet-vector 30 31 32 33))
         (stream (make-handover-stream payload 1)))
    (setf (boomer::record-layer-read-cipher
           (boomer::tls-stream-record-layer stream))
          nil)
    (signals error (boomer::adopt-record-layer-from-tls-stream stream))
    (is (not (boomer::tls-stream-spent-p stream))
        "A handover that fails partway also leaves the stream unspent")
    (is (= 3 (boomer::tls-stream-buffer-remaining stream))
        "with the plaintext put back rather than lost between the two owners")
    (is (= 31 (read-byte stream))
        "and the next octet is the one the reader was owed")
    (write-byte 99 stream)
    (finish-output stream)
    (is (zerop (boomer::tls-stream-output-position stream))
        "and the write side still works")))

;;;; Public API Surface

(test record-engine-contract-is-public
  "Every name a caller needs in order to drive the record engine is external in
   BOOMER.

   The engine is driven from outside the package, so a name that is merely
   present is not enough: an internal name reaches a caller only through a
   double-colon reference, which is legal but is not a promise the project has
   made.  External visibility is the promise.

   The check has a control, because an assertion that only ever looks at names
   we intend to publish would pass whatever the package did.  The withheld names
   are asserted to stay withheld: the transport and key material reachable from
   a layer, the queue the layer stages its own records in, and others.  Among
   them is
   RECORD-LAYER-INBOUND-HELD-P, which answers nothing a caller cannot get from
   RECORD-LAYER-MESSAGE-AVAILABLE-P together with a zero return from
   RECORD-LAYER-TAKE-PLAINTEXT."
  (let ((contract '(;; The engine verbs, and the one way to obtain a layer.
                    "RECORD-LAYER-FEED-CIPHERTEXT"
                    "RECORD-LAYER-INPUT-WANTED"
                    "RECORD-LAYER-MESSAGE-AVAILABLE-P"
                    "RECORD-LAYER-TAKE-MESSAGE"
                    "RECORD-LAYER-TAKE-PLAINTEXT"
                    "RECORD-LAYER-PLAINTEXT-AVAILABLE"
                    "RECORD-LAYER-NOTE-TRANSPORT-EOF"
                    "RECORD-LAYER-SUBMIT-PLAINTEXT"
                    "RECORD-LAYER-PENDING-OUTPUT"
                    "RECORD-LAYER-ACK-OUTPUT"
                    "ADOPT-RECORD-LAYER-FROM-TLS-STREAM"
                    ;; What the driver asks before arming interest, and the
                    ;; alert it stages through the layer's own queue.
                    "RECORD-LAYER-READINESS"
                    "RECORD-LAYER-STAGE-ALERT"
                    "RECORD-LAYER-OUTPUT-PENDING-P"
                    "RECORD-LAYER-OUTPUT-REMAINING"
                    "RECORD-LAYER-TRANSPORT-EOF-P"
                    ;; How many NewSessionTickets the layer has cached, which
                    ;; is how a driver learns one arrived.
                    "RECORD-LAYER-TICKETS-CACHED"
                    ;; A KeyUpdate the driver initiates.
                    "RECORD-LAYER-REQUEST-KEY-UPDATE"
                    ;; Whether the stream that was handed over still owns
                    ;; anything.
                    "TLS-STREAM-SPENT-P"
                    ;; The faults the engine signals, their parent, and the
                    ;; readers that say what went wrong.
                    "TLS-RECORD-ERROR"
                    "TLS-RECORD-ERROR-CONTENT-TYPE"
                    "TLS-PLAINTEXT-PENDING"
                    "TLS-OUTPUT-IN-FLIGHT"
                    "TLS-OUTPUT-ACK-OVERRUN"
                    "TLS-STREAM-SPENT"
                    "TLS-PLAINTEXT-PENDING-AVAILABLE"
                    "TLS-OUTPUT-IN-FLIGHT-OUTSTANDING"
                    "TLS-OUTPUT-ACK-OVERRUN-ACKNOWLEDGED"
                    "TLS-OUTPUT-ACK-OVERRUN-OUTSTANDING"
                    "TLS-STREAM-SPENT-OPERATION"
                    "TLS-RECORD-LAYER-ENDED"
                    "TLS-RECORD-LAYER-ENDED-OPERATION"
                    "TLS-RECORD-LAYER-ENDED-CAUSE"
                    "TLS-RECORD-FLOOD"
                    "TLS-RECORD-FLOOD-KIND"
                    "TLS-RECORD-FLOOD-LIMIT"
                    "TLS-RECORD-LAYER-MISUSE"
                    ;; The answer a driver owes for a fault it caught.
                    "CLASSIFY-RECORD-FAULT"
                    ;; The content types the engine returns and accepts.
                    "+CONTENT-TYPE-CHANGE-CIPHER-SPEC+"
                    "+CONTENT-TYPE-ALERT+"
                    "+CONTENT-TYPE-HANDSHAKE+"
                    "+CONTENT-TYPE-APPLICATION-DATA+"
                    ;; The two alert levels, so a caller can build the alert the
                    ;; engine will not send for it.
                    "+ALERT-LEVEL-WARNING+"
                    "+ALERT-LEVEL-FATAL+"))
        (withheld '("RECORD-LAYER-INBOUND-HELD-P"
                    "ADOPT-RECORD-LAYER"
                    "+CONTENT-TYPE-INVALID+"
                    ;; The layer's queue for records it generates itself; a
                    ;; caller staging there would bypass the one-at-a-time
                    ;; refusal on its own submissions.
                    "RECORD-LAYER-STAGE-RECORD"
                    ;; The transport, and the key material: a cipher built
                    ;; from keys, and the two live ciphers.
                    "RECORD-LAYER-STREAM"
                    "RECORD-LAYER-INSTALL-KEYS"
                    "RECORD-LAYER-READ-CIPHER"
                    "RECORD-LAYER-WRITE-CIPHER"
                    ;; The state adoption carries for post-handshake messages,
                    ;; one reader per slot:
                    ;;   the two application traffic secrets;
                    ;;   the resumption secret;
                    ;;   the side;
                    ;;   the two ticket hostnames;
                    ;;   the ticket count;
                    ;;   the handshake reassembly buffer.
                    "RECORD-LAYER-READ-TRAFFIC-SECRET"
                    "RECORD-LAYER-WRITE-TRAFFIC-SECRET"
                    "RECORD-LAYER-RESUMPTION-SECRET"
                    "RECORD-LAYER-SIDE"
                    "RECORD-LAYER-TICKET-HOSTNAME"
                    "RECORD-LAYER-TICKET-VERIFIED-HOSTNAME"
                    "RECORD-LAYER-TICKET-COUNT"
                    "RECORD-LAYER-IN-HANDSHAKE"
                    ;; KeyUpdate state and the routes that change keys:
                    ;;   the received KeyUpdate count;
                    ;;   the staged, unframed KeyUpdates;
                    ;;   the pending write-key install;
                    ;;   the secret advance, the staging, and the servicing.
                    "RECORD-LAYER-KEY-UPDATE-COUNT"
                    "RECORD-LAYER-OUT-KEY-UPDATES"
                    "RECORD-LAYER-OUT-RECORD-KEY-UPDATE"
                    "RECORD-LAYER-ADVANCE-TRAFFIC-KEY"
                    "RECORD-LAYER-STAGE-KEY-UPDATE"
                    "RECORD-LAYER-SERVICE-KEY-UPDATE"))
        (not-public '())
        (leaked '())
        (absent '()))
    (dolist (name contract)
      (multiple-value-bind (symbol status) (find-symbol name :boomer)
        (cond ((null symbol) (push name absent))
              ((not (eq status :external)) (push (list name status) not-public)))))
    (dolist (name withheld)
      (multiple-value-bind (symbol status) (find-symbol name :boomer)
        (cond ((null symbol) (push name absent))
              ((eq status :external) (push name leaked)))))
    (is (null absent)
        "Named in the record engine contract but not present in BOOMER at all: ~{~A~^, ~}"
        (nreverse absent))
    (is (null not-public)
        "Part of the record engine contract but not external in BOOMER: ~
         ~{~{~A (~S)~}~^, ~}"
        (nreverse not-public))
    (is (null leaked)
        "Withheld from the record engine contract on purpose but exported anyway: ~
         ~{~A~^, ~}"
        (nreverse leaked))))

(test alert-error-readers-are-public
  "The level and description readers of TLS-ALERT-ERROR are external in BOOMER,
   as the condition class is, so a handler outside the package reads the alert
   it caught without a double-colon reference.

   The control is TLS-ALERT-ERROR itself, which is external."
  (dolist (name '("TLS-ALERT-ERROR" "TLS-ALERT-ERROR-LEVEL" "TLS-ALERT-ERROR-DESCRIPTION"))
    (multiple-value-bind (symbol status) (find-symbol name :boomer)
      (is (and symbol (eq status :external))
          "~A in BOOMER: status ~S, expected :EXTERNAL; check the export list in src/package.lisp"
          name status))))

(test handover-refuses-every-key-the-stream-supplies
  "One rule, applied the same way to every key: what the stream supplies cannot
   also be passed in.

   Each of these names something the handover takes off the stream itself, so a
   caller offering one is describing a connection that does not exist.  Two of
   them are the live ciphers, and getting those from anywhere but the stream is
   the hazard the whole design is arranged against: a cipher built fresh from
   the same key starts its sequence number at zero, which spends nonces the
   connection has already used.  Others are the traffic secrets and the inputs
   a NewSessionTicket needs, which come from the handshake the stream ran, and
   the count of KeyUpdate replies the stream is owed.

   The point of the test is that the answer is the same every time.  Refusing
   some and quietly dropping others leaves a caller believing it installed
   something it did not, and the belief is never corrected.  A refusal counts
   only when it is the handover's own, naming the key: an unknown-keyword error
   from further down is not one.

   Each key is also checked to leave the stream unspent and still holding its
   partial handshake message, since a refusal that happened after the
   connection moved would be a refusal in name only.

   The last arm checks the list itself: every keyword ADOPT-RECORD-LAYER accepts
   is either one a caller may set or one refused here, so a keyword added to the
   constructor and missing from the refusal fails."
  (let ((refused-keys '(:read-cipher :write-cipher :cipher-suite
                        :in-plaintext :in-plaintext-start
                        :side :read-traffic-secret :write-traffic-secret
                        :resumption-secret :ticket-hostname :ticket-verified-hostname
                        :in-handshake :key-update-replies-owed))
        (caller-keys '(:max-send-fragment :request-context
                       :max-in-ciphertext :max-in-plaintext
                       :max-out-plaintext :max-out-ciphertext
                       :max-empty-records :max-consecutive-alerts :max-key-updates)))
    (dolist (key refused-keys)
      (let* ((payload (boomer::octet-vector 50 51 52))
             (partial (boomer::octet-vector 4 0))
             (stream (make-handover-stream payload 0))
             (value (ecase key
                      ((:read-cipher :write-cipher) (handover-cipher 7))
                      (:cipher-suite boomer:+tls-aes-128-gcm-sha256+)
                      (:in-plaintext payload)
                      (:in-plaintext-start 0)
                      (:side :client)
                      ((:read-traffic-secret :write-traffic-secret :resumption-secret)
                       (boomer::make-octet-vector 32 :initial-element 1))
                      ((:ticket-hostname :ticket-verified-hostname) "refused.test")
                      (:in-handshake (copy-seq partial))
                      (:key-update-replies-owed 1)))
             (refusal nil))
        (setf (boomer::tls-stream-handshake-message-buffer stream)
              (boomer::handshake-buffer-append nil partial))
        (setf refusal
              (handler-case
                  (progn (boomer::adopt-record-layer-from-tls-stream stream key value)
                         nil)
                (error (condition) condition)))
        (is (and (typep refusal 'simple-error)
                 (not (typep refusal 'program-error))
                 (member key (simple-condition-format-arguments refusal)))
            "~S is refused by the handover, naming the key, got ~S" key refusal)
        (is (not (boomer:tls-stream-spent-p stream))
            "and the stream still owns its connection after refusing ~S" key)
        (is (equalp partial (boomer::tls-stream-handshake-message-buffer stream))
            "and the stream still holds its partial handshake message after refusing ~S"
            key)))
    (let ((accepted
            (let ((after-key (member '&key (sb-kernel:%fun-lambda-list
                                            #'boomer::adopt-record-layer))))
              (loop for parameter in (rest after-key)
                    until (member parameter lambda-list-keywords)
                    collect (let ((name (if (consp parameter) (first parameter) parameter)))
                              (if (consp name)
                                  (first name)
                                  (intern (symbol-name name) :keyword)))))))
      (is (not (null accepted))
          "ADOPT-RECORD-LAYER accepts keyword arguments")
      (is (null (set-difference accepted (append refused-keys caller-keys)))
          "Accepted by ADOPT-RECORD-LAYER and neither refused nor caller-set: ~S"
          (set-difference accepted (append refused-keys caller-keys)))
      (is (null (set-difference refused-keys accepted))
          "Refused but not accepted by ADOPT-RECORD-LAYER: ~S"
          (set-difference refused-keys accepted)))))

(test a-spent-stream-cannot-be-revived-through-the-public-name
  "Asking whether a stream is spent is public; saying that it is not is nobody's
   business but the handover's.

   A stream is marked spent because its transport and its live ciphers have gone
   to a record layer.  Clearing that mark does not give them back, it only stops
   the stream refusing work, and the two owners then advance one pair of
   sequence numbers between them.  On the write side that repeats a nonce.  So
   the question has a public answer and the assignment has none.

   The write is attempted rather than looked up, because looking it up answers a
   different question.  An image that once had a writer keeps the generic
   function after the writer is gone, so the name stays bound with nothing
   behind it; a fresh image does not have the name at all.  Both must refuse the
   write, and only doing the write shows that.

   The control is the reader: a check that only caught a missing writer would
   also pass if the whole name disappeared, which would break every caller
   rather than protect them."
  (let ((stream (make-handover-stream (boomer::octet-vector 40 41 42) 0))
        (write-refused nil))
    (is (not (boomer:tls-stream-spent-p stream))
        "A stream that still owns its connection reports itself unspent")
    (boomer::adopt-record-layer-from-tls-stream stream)
    (is (boomer:tls-stream-spent-p stream)
        "and reports itself spent once the handover has taken them")
    (setf write-refused
          (handler-case
              (progn (funcall (fdefinition '(setf boomer:tls-stream-spent-p))
                              nil stream)
                     nil)
            (error () t)))
    (is (eq t write-refused)
        "Nothing outside can unspend a stream through TLS-STREAM-SPENT-P")
    (is (boomer:tls-stream-spent-p stream)
        "and the stream is still spent after the attempt")))

;;;; A record cut short by end of file

(defun %incomplete-record-condition (octets)
  "Read one record from an input stream holding OCTETS. Return the TLS-ERROR
   signalled, or NIL."
  (handler-case
      (progn (boomer::read-tls-record (flexi-streams:make-in-memory-input-stream octets))
             nil)
    (boomer:tls-error (e) e)))

(test short-record-header-signals-incomplete-record-error
  "Three header octets then end of file signal TLS-INCOMPLETE-RECORD-ERROR,
   a TLS-DECODE-ERROR, with PART :HEADER, EXPECTED 5, and RECEIVED 3."
  (let ((e (%incomplete-record-condition (subseq (record-octets 23 #(1 2 3 4)) 0 3))))
    (is (typep e 'boomer:tls-incomplete-record-error))
    (is (typep e 'boomer:tls-decode-error))
    (when (typep e 'boomer:tls-incomplete-record-error)
      (is (eq :header (boomer:tls-incomplete-record-error-part e)))
      (is (eql 5 (boomer:tls-incomplete-record-error-expected e)))
      (is (eql 3 (boomer:tls-incomplete-record-error-received e))))
    (when e
      (is (search "Incomplete record header" (boomer:tls-error-message e))))))

(test short-record-fragment-signals-incomplete-record-error
  "A header announcing 10 fragment octets followed by 4 signals
   TLS-INCOMPLETE-RECORD-ERROR, a TLS-DECODE-ERROR, with PART :FRAGMENT,
   EXPECTED 10, and RECEIVED 4."
  (let ((e (%incomplete-record-condition
            (subseq (record-octets 23 (boomer::make-octet-vector 10)) 0 9))))
    (is (typep e 'boomer:tls-incomplete-record-error))
    (is (typep e 'boomer:tls-decode-error))
    (when (typep e 'boomer:tls-incomplete-record-error)
      (is (eq :fragment (boomer:tls-incomplete-record-error-part e)))
      (is (eql 10 (boomer:tls-incomplete-record-error-expected e)))
      (is (eql 4 (boomer:tls-incomplete-record-error-received e))))
    (when e
      (is (search "Incomplete record fragment" (boomer:tls-error-message e))))))

(defun %fed-record-eof-condition (octets end)
  "Feed the first END of OCTETS to an inbound layer, then note transport end of
   file. Return the TLS-ERROR signalled, or NIL."
  (let ((layer (inbound-layer)))
    (boomer::record-layer-feed-ciphertext layer octets :start 0 :end end)
    (handler-case (progn (boomer::record-layer-note-transport-eof layer) nil)
      (boomer:tls-error (e) e))))

(test fed-record-cut-in-header-signals-incomplete-record-error
  "Two fed header octets then end of file signal TLS-INCOMPLETE-RECORD-ERROR,
   a TLS-DECODE-ERROR, with PART :HEADER, EXPECTED 5, and RECEIVED 2."
  (let ((e (%fed-record-eof-condition
            (record-octets boomer::+content-type-handshake+ (counting-payload 9)) 2)))
    (is (typep e 'boomer:tls-incomplete-record-error))
    (is (typep e 'boomer:tls-decode-error))
    (when (typep e 'boomer:tls-incomplete-record-error)
      (is (eq :header (boomer:tls-incomplete-record-error-part e)))
      (is (eql 5 (boomer:tls-incomplete-record-error-expected e)))
      (is (eql 2 (boomer:tls-incomplete-record-error-received e))))
    (when e
      (is (search "Truncated record" (boomer:tls-error-message e))))))

(test fed-record-cut-in-body-signals-incomplete-record-error
  "A fed header announcing 9 body octets, 4 of them fed, then end of file
   signal TLS-INCOMPLETE-RECORD-ERROR, a TLS-DECODE-ERROR, with PART :FRAGMENT,
   EXPECTED 9, and RECEIVED 4."
  (let ((e (%fed-record-eof-condition
            (record-octets boomer::+content-type-handshake+ (counting-payload 9)) 9)))
    (is (typep e 'boomer:tls-incomplete-record-error))
    (is (typep e 'boomer:tls-decode-error))
    (when (typep e 'boomer:tls-incomplete-record-error)
      (is (eq :fragment (boomer:tls-incomplete-record-error-part e)))
      (is (eql 9 (boomer:tls-incomplete-record-error-expected e)))
      (is (eql 4 (boomer:tls-incomplete-record-error-received e))))
    (when e
      (is (search "Truncated record" (boomer:tls-error-message e))))))

;;;; Readiness, and the records the layer stages for itself

(defun readiness-equal (layer expected)
  "True when the readiness report of LAYER holds exactly the keywords in
   EXPECTED, each of them once."
  (let ((report (boomer::record-layer-readiness layer)))
    (and (= (length report) (length (remove-duplicates report)))
         (null (set-exclusive-or report expected)))))

(defun unencrypted-records (records)
  "Each unencrypted record in RECORDS as (CONTENT-TYPE . BODY)."
  (mapcar (lambda (record) (cons (aref record 0) (subseq record 5))) records))

(test readiness-reports-write-interest-without-framing-a-record
  "Readiness reports staged output as write interest and frames nothing, so the
   write sequence number stays where it was.

   The control is the framing verb on the same layer: its first call spends a
   sequence number, and asking again without an acknowledgement returns the
   identical record and spends nothing more."
  (let ((layer (outbound-layer (outbound-cipher) :max-send-fragment 16)))
    (is (readiness-equal layer '(:established :needs-read))
        "An idle layer wants ciphertext in and has nothing to send")
    (boomer::record-layer-submit-plaintext
     layer boomer::+content-type-application-data+ (counting-payload 40))
    (dotimes (i 3)
      (is (readiness-equal layer '(:established :needs-read :needs-write))
          "Staged plaintext is write interest"))
    (is (zerop (outbound-sequence-number layer))
        "Three readiness reports frame nothing")
    (let ((record (boomer::record-layer-pending-output layer)))
      (is (= 1 (outbound-sequence-number layer))
          "The framing verb spends a sequence number on its first call")
      (is (eq record (boomer::record-layer-pending-output layer))
          "A second unacknowledged framing call returns the identical record")
      (is (= 1 (outbound-sequence-number layer))
          "A second unacknowledged framing call spends no sequence number")
      (is (readiness-equal layer '(:established :needs-read :needs-write))
          "A framed record not yet acknowledged is write interest")
      (is (= 1 (outbound-sequence-number layer))
          "Reporting a framed record as write interest frames nothing"))))

(test readiness-tells-end-of-file-from-a-held-result
  "Input wanted is zero both while a finished result is held and once the
   transport is at end of file, and readiness reports the two differently.  End
   of file with output still owed is not closed until that output drains.

   The control is the reading between records, before either, which wants
   input."
  (let ((wire (record-octets boomer::+content-type-handshake+ (counting-payload 6))))
    (let ((layer (inbound-layer)))
      (is (= 5 (boomer::record-layer-input-wanted layer)))
      (is (readiness-equal layer '(:established :needs-read))
          "Between records the layer wants ciphertext")
      (feed-record layer wire 64)
      (is (zerop (boomer::record-layer-input-wanted layer)))
      (is (readiness-equal layer '(:established))
          "A held result is an established connection with no interest")
      (taken-message layer)
      (boomer::record-layer-note-transport-eof layer)
      (is (zerop (boomer::record-layer-input-wanted layer)))
      (is (readiness-equal layer '(:closed))
          "End of file with nothing owed is closed, and closed alone"))
    (let ((layer (outbound-layer (outbound-cipher))))
      (boomer::record-layer-submit-plaintext
       layer boomer::+content-type-application-data+ (counting-payload 4))
      (boomer::record-layer-note-transport-eof layer)
      (is (readiness-equal layer '(:established :needs-write))
          "End of file with output owed is established with write interest")
      (drain-outbound layer 64)
      (is (readiness-equal layer '(:closed))
          "End of file is closed once the owed output has drained"))))

(test readiness-with-a-message-held-names-no-interest
  "While a finished message is held the report is exactly (:ESTABLISHED): no
   read interest and no write interest on a connection that is neither idle nor
   finished.  A driver that sleeps on an empty interest set alone never wakes
   again; RECORD-LAYER-MESSAGE-AVAILABLE-P reports the held message.

   The control is the same layer once the message is taken, which wants input
   again."
  (let ((layer (inbound-layer))
        (wire (record-octets boomer::+content-type-alert+ (boomer::octet-vector 1 0))))
    (feed-record layer wire 64)
    (is (readiness-equal layer '(:established))
        "A held message leaves no interest at all")
    (is (boomer::record-layer-message-available-p layer)
        "A held message is reported available until it is taken")
    (is (zerop (boomer::record-layer-feed-ciphertext layer wire))
        "The feed takes nothing while a message is held")
    (is (equalp (boomer::octet-vector 1 0) (taken-message layer)))
    (is (readiness-equal layer '(:established :needs-read))
        "Taking it restores read interest")))

(test fatal-alert-staged-mid-drain-follows-the-framed-record
  "A fatal alert staged while a record is half sent leaves every octet of that
   record as it was handed out, and goes onto the wire directly after it, ahead
   of the rest of the submission.

   The control is the same sequence without the alert, where the remaining
   records of the submission follow instead."
  (let ((layer (outbound-layer (outbound-cipher) :max-send-fragment 16)))
    (boomer::record-layer-submit-plaintext
     layer boomer::+content-type-application-data+ (counting-payload 40))
    (let* ((record (boomer::record-layer-pending-output layer))
           (framed (copy-seq record)))
      (boomer::record-layer-ack-output layer 7)
      (is (= 24 (boomer::record-layer-stage-alert
                 layer boomer:+alert-level-fatal+ boomer:+alert-internal-error+))
          "Staging returns the 24 submitted octets that were never framed")
      (is (equalp framed record)
          "Staging changes no octet of the record already handed out")
      (is (= 1 (outbound-sequence-number layer))
          "Staging a fatal alert frames no record")
      (multiple-value-bind (again from to) (boomer::record-layer-pending-output layer)
        (is (eq record again)
            "The half-sent record is still the one on offer")
        (is (= 7 from)
            "The half-sent record resumes where the transport stopped")
        (is (= (length framed) to)))
      (multiple-value-bind (received records) (drain-outbound layer 5)
        (is (= 2 (length records))
            "The half-sent record and the alert go out, and nothing of the tail")
        (is (= 2 (outbound-sequence-number layer)))
        (is (equalp framed (first records))
            "The record on the wire is byte-identical to the one handed out")
        (is (equalp (concatenate '(vector (unsigned-byte 8))
                                 (subseq framed 7) (second records))
                    received)
            "The transport receives the rest of that record, then the alert"))))
  (let ((layer (outbound-layer (outbound-cipher) :max-send-fragment 16)))
    (boomer::record-layer-submit-plaintext
     layer boomer::+content-type-application-data+ (counting-payload 40))
    (boomer::record-layer-pending-output layer)
    (boomer::record-layer-ack-output layer 7)
    (multiple-value-bind (received records) (drain-outbound layer 5)
      (declare (ignore received))
      (is (= 3 (length records))
          "Without the alert the three records of the submission go out")
      (is (= 3 (outbound-sequence-number layer))))))

(test warning-alert-queues-behind-a-submission-and-a-fatal-alert-precedes-both
  "Framing order.  A warning alert staged while a submission drains goes out
   after the submission, and a record the layer stages after the warning goes
   out after the warning.

   The control is a second layer staged the same way with a fatal alert staged
   last: it goes out directly after the half-sent record, ahead of both, and
   neither the rest of the submission nor the queue reaches the wire.  The
   records are unencrypted so their content types are visible."
  (let ((payload (counting-payload 6))
        (own (boomer::octet-vector 24 0 0 1 0)))
    (flet ((staged-layer ()
             (let ((layer (boomer::make-record-layer nil :max-send-fragment 5)))
               (boomer::record-layer-submit-plaintext
                layer boomer::+content-type-handshake+ payload)
               (boomer::record-layer-pending-output layer)
               (boomer::record-layer-ack-output layer 2)
               (is (zerop (boomer::record-layer-stage-alert
                           layer boomer:+alert-level-warning+
                           boomer:+alert-user-canceled+))
                   "A warning alert discards nothing")
               (boomer::record-layer-stage-record
                layer boomer::+content-type-handshake+ own)
               layer)))
      (let ((layer (staged-layer)))
        (is (equalp (list (cons 22 (subseq payload 0 5))
                          (cons 22 (subseq payload 5 6))
                          (cons 21 (boomer::octet-vector 1 90))
                          (cons 22 own))
                    (unencrypted-records (nth-value 1 (drain-outbound layer 3))))
            "Submission, then the warning alert, then the layer's own record"))
      (let ((layer (staged-layer)))
        (is (= 1 (boomer::record-layer-stage-alert
                  layer boomer:+alert-level-fatal+ boomer:+alert-internal-error+))
            "The fatal alert discards the one submitted octet never framed")
        (is (equalp (list (cons 22 (subseq payload 0 5))
                          (cons 21 (boomer::octet-vector 2 80)))
                    (unencrypted-records (nth-value 1 (drain-outbound layer 3))))
            "The half-sent record, then the fatal alert, and nothing else")))))

(test fatal-alert-reports-the-submission-octets-it-discarded
  "The count a fatal alert returns is the number of submitted octets never
   framed, taken at three points: before any record, after one record of three,
   and after the whole submission.  Framed octets are never counted, because
   they are already owed to the peer."
  (dolist (point '((0 . 40) (1 . 24) (3 . 0)))
    (destructuring-bind (framed . expected) point
      (let ((layer (outbound-layer (outbound-cipher) :max-send-fragment 16)))
        (boomer::record-layer-submit-plaintext
         layer boomer::+content-type-application-data+ (counting-payload 40))
        (dotimes (i framed)
          (multiple-value-bind (record start end)
              (boomer::record-layer-pending-output layer)
            (declare (ignore record))
            (boomer::record-layer-ack-output layer (- end start))))
        (is (= expected (boomer::record-layer-stage-alert
                         layer boomer:+alert-level-fatal+
                         boomer:+alert-internal-error+))
            "~D record~:P framed: ~D octets discarded" framed expected)
        (drain-outbound layer 64)
        (is (= (1+ framed) (outbound-sequence-number layer))
            "After ~D record~:P and a fatal alert, only the alert is framed" framed)))))

(test record-layer-refuses-work-after-failure
  "Once a fatal alert is staged the layer refuses further submissions and any
   second alert.  The same holds after a fed record raises a fault: the feed
   refuses further octets, and the fatal alert of the driver is accepted exactly
   once.

   The control is a layer that has not failed, which takes the same submission."
  (let ((layer (outbound-layer (outbound-cipher))))
    (boomer::record-layer-stage-alert
     layer boomer:+alert-level-fatal+ boomer:+alert-internal-error+)
    (signals boomer::tls-record-layer-ended
      (boomer::record-layer-submit-plaintext
       layer boomer::+content-type-application-data+ (counting-payload 4)))
    (signals boomer::tls-record-layer-ended
      (boomer::record-layer-stage-alert
       layer boomer:+alert-level-fatal+ boomer:+alert-internal-error+))
    (signals boomer::tls-record-layer-ended
      (boomer::record-layer-stage-alert
       layer boomer:+alert-level-warning+ boomer:+alert-user-canceled+))
    (is (= 1 (length (nth-value 1 (drain-outbound layer 64))))
        "Only the one accepted alert reaches the wire"))
  (let ((layer (inbound-layer)))
    (signals boomer:tls-decode-error
      (boomer::record-layer-feed-ciphertext layer (record-octets 99 (counting-payload 3))))
    (is (readiness-equal layer '(:failed))
        "A fed fault is reported as failed, with nothing yet owed")
    (let ((refusal (handler-case
                       (boomer::record-layer-submit-plaintext
                        layer boomer::+content-type-application-data+
                        (counting-payload 4))
                     (error (condition) condition))))
      (is (typep refusal 'boomer::tls-record-layer-ended)
          "A submission after the fault is refused")
      (is (typep refusal 'boomer:tls-record-error)
          "The refusal after a fault is a TLS-RECORD-ERROR")
      (when (typep refusal 'boomer::tls-record-layer-ended)
        (is (eq :submit (boomer::tls-record-layer-ended-operation refusal)))
        (is (eq :failed (boomer::tls-record-layer-ended-cause refusal)))))
    (signals boomer::tls-record-layer-ended
      (boomer::record-layer-feed-ciphertext layer (counting-payload 4)))
    (is (zerop (boomer::record-layer-feed-ciphertext layer (counting-payload 0)))
        "An empty hand-over is still answered, and takes nothing")
    (is (zerop (boomer::record-layer-input-wanted layer))
        "A failed layer wants no input")
    (is (zerop (boomer::record-layer-stage-alert
                layer boomer:+alert-level-fatal+ boomer:+alert-decode-error+))
        "The fatal alert of the driver is accepted")
    (is (readiness-equal layer '(:failed :needs-write)))
    (signals boomer::tls-record-layer-ended
      (boomer::record-layer-stage-alert
       layer boomer:+alert-level-fatal+ boomer:+alert-decode-error+)))
  (let ((layer (outbound-layer (outbound-cipher))))
    (is (= 4 (boomer::record-layer-submit-plaintext
              layer boomer::+content-type-application-data+ (counting-payload 4)))
        "A layer that has not failed takes the same submission")))

(test failed-state-keeps-write-interest-until-the-alert-drains
  "From the moment a fatal alert is staged the report carries :FAILED with
   :NEEDS-WRITE, through partial acknowledgements of the alert record, and
   drops :NEEDS-WRITE only when the last octet is acknowledged.

   The control is the reading one octet before the end."
  (let ((layer (outbound-layer (outbound-cipher))))
    (boomer::record-layer-stage-alert
     layer boomer:+alert-level-fatal+ boomer:+alert-internal-error+)
    (is (readiness-equal layer '(:failed :needs-write))
        "A staged fatal alert is write interest before it is framed")
    (multiple-value-bind (record start end) (boomer::record-layer-pending-output layer)
      (declare (ignore record start))
      (boomer::record-layer-ack-output layer 3)
      (is (readiness-equal layer '(:failed :needs-write))
          "Part of the alert out is still write interest")
      (boomer::record-layer-ack-output layer (- end 4))
      (is (readiness-equal layer '(:failed :needs-write))
          "One octet short of the end the alert is still write interest")
      (boomer::record-layer-ack-output layer 1)
      (is (readiness-equal layer '(:failed))
          "With the alert drained, failed stands alone")
      (is (null (boomer::record-layer-pending-output layer))
          "A drained fatal alert leaves nothing to send"))))

(test fed-fault-reports-failed-before-the-driver-catches-it
  "A protocol fault raised by the feed sets the failed state as it is signalled,
   so a handler that runs before any unwind already reads :FAILED, and the
   partly read record is abandoned.  Truncation reported by the end of file verb
   does the same.

   The control is a caller error in the arguments of the feed, which is not a
   protocol fault and leaves the layer established."
  (let ((layer (inbound-layer))
        (seen nil))
    (handler-case
        (handler-bind ((boomer:tls-error
                         (lambda (condition)
                           (declare (ignore condition))
                           (setf seen (boomer::record-layer-readiness layer)))))
          (boomer::record-layer-feed-ciphertext
           layer (record-octets 99 (counting-payload 3))))
      (boomer:tls-error () nil))
    (is (member :failed seen)
        "A handler reads :FAILED before the stack unwinds")
    (is (not (member :established seen))
        "A handler reads no :ESTABLISHED before the stack unwinds")
    (is (not (boomer::record-layer-input-pending-p layer))
        "The partly read record is abandoned"))
  (let ((layer (inbound-layer)))
    (boomer::record-layer-feed-ciphertext
     layer (record-octets boomer::+content-type-handshake+ (counting-payload 9))
     :start 0 :end 7)
    (handler-case (boomer::record-layer-note-transport-eof layer)
      (boomer:tls-decode-error () nil))
    (is (readiness-equal layer '(:failed))
        "A truncated record at end of file is a failure"))
  (let ((layer (inbound-layer)))
    (signals error
      (boomer::record-layer-feed-ciphertext layer (counting-payload 4) :start 3 :end 9))
    (is (readiness-equal layer '(:established :needs-read))
        "A span outside the buffer is a caller error, not a protocol fault")))

(test clean-close-reports-closed-once-close-notify-has-drained
  "A staged close_notify is write interest until its last octet is
   acknowledged, then the report is exactly (:CLOSED).  A submission after the
   close is staged is refused, because it would follow the close onto the wire.

   The control is the reading one octet before the alert drains, which is still
   established."
  (let ((layer (outbound-layer (outbound-cipher))))
    (is (zerop (boomer::record-layer-stage-alert
                layer boomer:+alert-level-warning+ boomer:+alert-close-notify+)))
    (is (readiness-equal layer '(:established :needs-read :needs-write))
        "A staged close is write interest on an established connection")
    (let ((refusal (handler-case
                       (boomer::record-layer-submit-plaintext
                        layer boomer::+content-type-application-data+
                        (counting-payload 4))
                     (error (condition) condition))))
      (is (typep refusal 'boomer::tls-record-layer-ended)
          "A submission after the close is refused")
      (when (typep refusal 'boomer::tls-record-layer-ended)
        (is (eq :close-notify (boomer::tls-record-layer-ended-cause refusal)))))
    (multiple-value-bind (record start end) (boomer::record-layer-pending-output layer)
      (declare (ignore record start))
      (boomer::record-layer-ack-output layer (1- end))
      (is (readiness-equal layer '(:established :needs-read :needs-write))
          "One octet short of the end the close is still owed")
      (boomer::record-layer-ack-output layer 1))
    (is (readiness-equal layer '(:closed))
        "With close_notify drained the connection is closed")))

;;;; Flood caps on the fed path

;;; The layer drops an empty application-data record rather than holding it,
;;; and hands an alert to the driver as an opaque message, so a driver never
;;; sees one and cannot count the other by level.  The caps therefore live on
;;; the layer.

(defun sealed-record (cipher content-type body)
  "One whole encrypted record as it appears on the wire: BODY sealed by CIPHER
   with inner type CONTENT-TYPE, under the application_data outer type."
  (record-octets boomer::+content-type-application-data+
                 (boomer::tls13-encrypt-record cipher content-type body)))

(defun fed-condition (layer wire)
  "The condition that offering WIRE to LAYER once signals, or NIL when the offer
   signals nothing."
  (handler-case (progn (boomer::record-layer-feed-ciphertext layer wire) nil)
    (error (condition) condition)))

(defun served-count (layer wire n &key take)
  "Offer WIRE to LAYER N times and count the offers it consumed whole without
   signalling.  With TAKE, the message each offer leaves is taken before the
   next, as a driver does."
  (loop repeat n
        count (and (= (length wire) (boomer::record-layer-feed-ciphertext layer wire))
                   (or (not take) (taken-message layer)))))

(test flood-caps-are-constructor-and-adoption-arguments
  "The three flood caps default to the constants the blocking path enforces, and
   a constructor argument or an adoption argument sets each one.  An adopted cap
   is the one the fed path enforces: with an empty-record cap of 2 the third
   empty record is refused.

   The control is an adoption with no cap arguments, which carries the defaults
   and serves that third empty record."
  (let ((layer (boomer::make-record-layer nil)))
    (is (= boomer::+max-empty-records+ (boomer::record-layer-max-empty-records layer)))
    (is (= boomer::+max-warning-alerts+
           (boomer::record-layer-max-consecutive-alerts layer)))
    (is (= boomer::+max-key-updates+ (boomer::record-layer-max-key-updates layer))))
  (let ((layer (boomer::make-record-layer nil :max-empty-records 3
                                              :max-consecutive-alerts 2
                                              :max-key-updates 1)))
    (is (= 3 (boomer::record-layer-max-empty-records layer)))
    (is (= 2 (boomer::record-layer-max-consecutive-alerts layer)))
    (is (= 1 (boomer::record-layer-max-key-updates layer))))
  (flet ((adopted (&rest keys)
           (apply #'boomer::adopt-record-layer-from-tls-stream
                  (make-handover-stream (boomer::octet-vector) 0) keys))
         (empty-records (n)
           ;; The peer seals with its own copy of the layer's read keys.
           (let ((peer (handover-cipher 1)))
             (loop repeat n
                   collect (sealed-record peer boomer::+content-type-application-data+
                                          (boomer::octet-vector))))))
    (let ((layer (adopted :max-empty-records 2 :max-consecutive-alerts 1
                          :max-key-updates 7)))
      (is (= 2 (boomer::record-layer-max-empty-records layer)))
      (is (= 1 (boomer::record-layer-max-consecutive-alerts layer)))
      (is (= 7 (boomer::record-layer-max-key-updates layer)))
      (destructuring-bind (first second third) (empty-records 3)
        (is (= (length first) (boomer::record-layer-feed-ciphertext layer first)))
        (is (= (length second) (boomer::record-layer-feed-ciphertext layer second))
            "The second empty record, the last an adopted cap of 2 allows, is served")
        (is (typep (fed-condition layer third) 'boomer::tls-record-flood)
            "The third empty record is refused under an adopted cap of 2")))
    (let ((layer (adopted)))
      (is (= boomer::+max-empty-records+ (boomer::record-layer-max-empty-records layer)))
      (is (= boomer::+max-warning-alerts+
             (boomer::record-layer-max-consecutive-alerts layer)))
      (is (= boomer::+max-key-updates+ (boomer::record-layer-max-key-updates layer)))
      (destructuring-bind (first second third) (empty-records 3)
        (boomer::record-layer-feed-ciphertext layer first)
        (boomer::record-layer-feed-ciphertext layer second)
        (is (= (length third) (boomer::record-layer-feed-ciphertext layer third))
            "Under the default cap the third empty record is served")))))

(test empty-record-cap-serves-the-last-and-refuses-the-next
  "Under the default cap of 32, thirty-two consecutive empty application-data
   records are consumed and the thirty-third is refused with TLS-RECORD-FLOOD,
   a TLS-RECORD-ERROR, which fails the layer.

   The control is the same run with one non-empty application-data record after
   the thirty-second: the count starts again and thirty-two more empty records
   are served."
  (let ((empty (record-octets boomer::+content-type-application-data+
                              (boomer::octet-vector)))
        (data (record-octets boomer::+content-type-application-data+
                             (counting-payload 3))))
    (is (= 32 boomer::+max-empty-records+))
    (let ((layer (inbound-layer)))
      (is (= 32 (served-count layer empty 32))
          "Thirty-two consecutive empty records are served")
      (is (readiness-equal layer '(:established :needs-read))
          "The thirty-second empty record leaves the layer established")
      (let ((refusal (fed-condition layer empty)))
        (is (typep refusal 'boomer::tls-record-flood)
            "The thirty-third empty record is refused")
        (is (typep refusal 'boomer:tls-record-error)
            "The refusal is a TLS-RECORD-ERROR")
        (when (typep refusal 'boomer::tls-record-flood)
          (is (eq :empty-records (boomer::tls-record-flood-kind refusal)))
          (is (= 32 (boomer::tls-record-flood-limit refusal)))))
      (is (readiness-equal layer '(:failed))
          "The refusal fails the layer"))
    (let ((layer (inbound-layer)))
      (served-count layer empty 32)
      (is (= (length data) (boomer::record-layer-feed-ciphertext layer data)))
      (is (equalp (counting-payload 3) (handover-drain layer)))
      (is (= 32 (served-count layer empty 32))
          "After a non-empty record thirty-two more empty records are served")
      (is (readiness-equal layer '(:established :needs-read))))))

(test alert-cap-serves-the-last-and-refuses-the-next
  "Under the default cap of 4, four alert records with no non-empty application
   data between them are handed out, and the fifth is refused with
   TLS-RECORD-FLOOD and never held.  The count covers
   every alert level, because the layer does not interpret alerts.

   The control is the fourth alert, a fatal one, which is held and taken like
   any message."
  (let ((alerts (mapcar (lambda (body)
                          (record-octets boomer::+content-type-alert+ body))
                        (list (boomer::octet-vector 1 90) (boomer::octet-vector 1 90)
                              (boomer::octet-vector 1 90) (boomer::octet-vector 2 40)
                              (boomer::octet-vector 1 90))))
        (layer (inbound-layer)))
    (is (= 4 boomer::+max-warning-alerts+))
    (loop for wire in (subseq alerts 0 4)
          for i from 1
          do (is (= (length wire) (boomer::record-layer-feed-ciphertext layer wire)))
             (is (equalp (subseq wire 5) (taken-message layer))
                 "Alert ~D of 4 is handed out" i))
    (let ((refusal (fed-condition layer (fifth alerts))))
      (is (typep refusal 'boomer::tls-record-flood)
          "The fifth consecutive alert is refused")
      (is (typep refusal 'boomer:tls-record-error)
          "The refusal is a TLS-RECORD-ERROR")
      (when (typep refusal 'boomer::tls-record-flood)
        (is (eq :alerts (boomer::tls-record-flood-kind refusal)))
        (is (= 4 (boomer::tls-record-flood-limit refusal)))))
    (is (not (boomer::record-layer-message-available-p layer))
        "The refused alert is not held")
    (is (readiness-equal layer '(:failed))
        "The refusal fails the layer")))

(test non-empty-application-data-resets-the-alert-count
  "A non-empty application-data record between alerts starts the alert count
   again: four alerts, one record of application data, then four more alerts are
   all handed out, and the next one is refused.

   The control is an empty application-data record in the same place.  It
   carries no data and leaves the count where it was, so the next alert is
   refused."
  (let ((alert (record-octets boomer::+content-type-alert+ (boomer::octet-vector 1 90)))
        (data (record-octets boomer::+content-type-application-data+
                             (counting-payload 3)))
        (empty (record-octets boomer::+content-type-application-data+
                              (boomer::octet-vector))))
    (let ((layer (inbound-layer)))
      (is (= 4 (served-count layer alert 4 :take t)))
      (is (= (length data) (boomer::record-layer-feed-ciphertext layer data)))
      (is (equalp (counting-payload 3) (handover-drain layer)))
      (is (= 4 (served-count layer alert 4 :take t))
          "Four more alerts are handed out after a non-empty record")
      (is (typep (fed-condition layer alert) 'boomer::tls-record-flood)
          "The fifth alert since the non-empty record is refused"))
    (let ((layer (inbound-layer)))
      (is (= 4 (served-count layer alert 4 :take t)))
      (is (= (length empty) (boomer::record-layer-feed-ciphertext layer empty))
          "The empty record is served")
      (is (typep (fed-condition layer alert) 'boomer::tls-record-flood)
          "After an empty record the fifth alert is refused"))))

;;;; Answering a fault: the frozen table

(defun frozen-fault-table ()
  "Every signalling site reachable from the exported record engine verbs, as
   (SITE CONDITION ANSWER LEVEL DESCRIPTION).  ANSWER is :ALERT, :DRIVER-FAULT,
   or :UNCLASSIFIED; LEVEL and DESCRIPTION are the alert owed, NIL for a driver
   fault.  A change here is a change to what reaches the wire."
  '(;; Protocol faults: an alert is owed.
    ("record-layer-begin-inbound-body: declared length over the inbound budget"
     boomer::tls-record-overflow :alert 2 22)
    ("record-layer-hold-inbound: plaintext over the inbound budget"
     boomer::tls-record-overflow :alert 2 22)
    ("tls13-decrypt-record: inner plaintext over 2^14 + 1 octets"
     boomer::tls-record-overflow :alert 2 22)
    ("record-layer-begin-inbound-body: content type outside 20 to 24"
     boomer::tls-decode-error :alert 2 50)
    ("record-layer-note-transport-eof: transport closed part way through a record"
     boomer::tls-incomplete-record-error :alert 2 50)
    ("record-layer-complete-inbound-record: change_cipher_spec over its cap"
     boomer::tls-handshake-error :alert 2 10)
    ("record-layer-complete-inbound-record: outer type other than application_data under a cipher"
     boomer::tls-handshake-error :alert 2 10)
    ("tls13-decrypt-record: authentication failure, or no inner content type"
     boomer::tls-mac-error :alert 2 20)
    ("aead-encrypt, aead-decrypt, aead-increment-sequence: unsupported suite, bad key length, sequence overflow"
     boomer::tls-crypto-error :alert 2 80)
    ("record-layer-hold-inbound: consecutive empty application-data records over the cap"
     boomer::tls-record-flood :alert 2 10)
    ("record-layer-hold-inbound: consecutive alert records over the cap"
     boomer::tls-record-flood :alert 2 10)
    ("record-layer-service-handshake: empty handshake record"
     boomer::tls-decode-error :alert 2 50)
    ("check-handshake-buffer-size: message over *max-handshake-message-size*"
     boomer::tls-handshake-error :alert 2 10)
    ("record-layer-service-handshake-message: NewSessionTicket at a server"
     boomer::tls-handshake-error :alert 2 10)
    ("record-layer-service-handshake-message: type neither NewSessionTicket nor KeyUpdate"
     boomer::tls-handshake-error :alert 2 10)
    ("parse-handshake-message, parse-new-session-ticket, parse-extensions: malformed NewSessionTicket"
     boomer::tls-decode-error :alert 2 50)
    ("parse-new-session-ticket, parse-extensions, process-new-session-ticket: NewSessionTicket content refused"
     boomer::tls-handshake-error :alert 2 10)
    ("record-layer-service-key-update: KeyUpdate on a layer holding no read traffic secret"
     boomer::tls-post-handshake-unserviced :alert 2 80)
    ("record-layer-service-key-update: KeyUpdate body other than one octet"
     boomer::tls-decode-error :alert 2 50)
    ("record-layer-service-key-update: consecutive KeyUpdates over the cap"
     boomer::tls-record-flood :alert 2 10)
    ("record-layer-service-key-update: request_update neither 0 nor 1"
     boomer::tls-key-update-request-invalid :alert 2 47)
    ("record-layer-service-key-update: octets after the KeyUpdate in its record"
     boomer::tls-handshake-error :alert 2 10)
    ("record-layer-install-keys, record-layer-advance-traffic-key: key already in use, or no traffic secret"
     boomer::tls-crypto-error :alert 2 80)
    ("record-layer-hold-inbound: record other than handshake inside a fragmented handshake message"
     boomer::tls-handshake-interleaved :alert 2 10)
    ("record-layer-complete-inbound-record: change_cipher_spec inside a fragmented handshake message"
     boomer::tls-handshake-interleaved :alert 2 10)
    ("record-layer-complete-inbound-record: change_cipher_spec on a layer with a side"
     boomer::tls-handshake-error :alert 2 10)
    ;; The driver's own misuse: no alert is owed and the layer is unchanged.
    ("record-layer-submit-plaintext: second submission while one drains"
     boomer::tls-output-in-flight :driver-fault nil nil)
    ("record-layer-ack-output: count over what is outstanding"
     boomer::tls-output-ack-overrun :driver-fault nil nil)
    ("record-layer-feed-ciphertext: span outside the buffer"
     boomer::tls-record-layer-misuse :driver-fault nil nil)
    ("record-layer-feed-ciphertext: octets offered after the end-of-file verb"
     boomer::tls-record-layer-misuse :driver-fault nil nil)
    ("record-layer-submit-plaintext: span outside the buffer"
     boomer::tls-record-layer-misuse :driver-fault nil nil)
    ("record-layer-take-plaintext: span outside the buffer"
     boomer::tls-record-layer-misuse :driver-fault nil nil)
    ("record-layer-frame-next-record: fragment limit of zero"
     boomer::tls-record-layer-misuse :driver-fault nil nil)
    ("record-layer-stage-alert: level neither warning nor fatal"
     boomer::tls-record-layer-misuse :driver-fault nil nil)
    ("record-layer-ack-output: count not a non-negative integer"
     boomer::tls-record-layer-argument-type-error :driver-fault nil nil)
    ("record-layer-stage-alert: description not an octet"
     boomer::tls-record-layer-argument-type-error :driver-fault nil nil)
    ("record-layer-submit-plaintext, -feed-ciphertext, -stage-alert: direction ended"
     boomer::tls-record-layer-ended :driver-fault nil nil)
    ("record-layer-request-key-update, record-layer-stage-key-update: direction ended"
     boomer::tls-record-layer-ended :driver-fault nil nil)
    ("record-layer-request-key-update: layer holds no traffic secret"
     boomer::tls-record-layer-misuse :driver-fault nil nil)
    ("record-layer-read: record asked for while plaintext is held"
     boomer::tls-plaintext-pending :driver-fault nil nil)
    ("check-tls-stream-unspent: a stream used after its handover"
     boomer::tls-stream-spent :driver-fault nil nil)
    ;; Answered by the default, named so the answer is reviewed rather than
    ;; inherited.
    ("adopt-record-layer-from-tls-stream, adopt-record-layer: refused argument"
     simple-error :unclassified 2 80)
    ("adopt-record-layer: plaintext argument of the wrong type"
     simple-type-error :unclassified 2 80)
    ("adopt-record-layer: side, secret, hostname, or handshake buffer argument of the wrong type"
     simple-type-error :unclassified 2 80)))

(define-condition unlisted-record-fault (error) ()
  (:documentation "A fault no row of the frozen table names, standing for a defect
   nobody anticipated."))

(define-condition unlisted-ack-overrun (boomer::tls-output-ack-overrun) ()
  (:documentation "A subclass of a driver-fault condition that no row names."))

(define-condition unlisted-mac-error (boomer::tls-mac-error) ()
  (:documentation "A subclass of an alert-answered condition that no row names."))

(test fault-classifier-answers-the-frozen-table
  "Every row of the frozen table gets exactly its answer from
   CLASSIFY-RECORD-FAULT, and the classifier's own table names exactly the
   conditions the frozen table answers with an alert or a driver fault, so a row
   added on either side alone fails here.

   The control arm is a condition absent from the table: a fault unrelated to
   TLS, a subclass of a driver-fault condition, and a subclass of an alert
   condition.  Each is answered :UNCLASSIFIED with a fatal internal_error, never
   :DRIVER-FAULT and never nothing.  A classifier whose default owed nothing, or
   which matched subclasses, fails this arm and passes every row above it."
  (let ((rows (frozen-fault-table)))
    (dolist (row rows)
      (destructuring-bind (site condition answer level description) row
        (multiple-value-bind (got-answer got-level got-description)
            (boomer::classify-record-fault (make-condition condition))
          (is (equal (list answer level description)
                     (list got-answer got-level got-description))
              "~A: ~S answers ~S, expected ~S"
              site condition (list got-answer got-level got-description)
              (list answer level description)))))
    (let ((frozen (remove-duplicates
                   (loop for (nil condition answer) in rows
                         unless (eq answer :unclassified) collect condition)))
          (source (mapcar #'first (boomer::record-fault-answer-table))))
      (is (= (length source) (length (remove-duplicates source)))
          "The classifier table names a condition twice")
      (is (null (set-difference source frozen))
          "Classified but absent from the frozen table: ~S"
          (set-difference source frozen))
      (is (null (set-difference frozen source))
          "In the frozen table but absent from the classifier table: ~S"
          (set-difference frozen source)))
    (dolist (absent '(unlisted-record-fault unlisted-ack-overrun unlisted-mac-error))
      (is (null (find absent rows :key #'second))
          "~S is absent from the frozen table" absent)
      (multiple-value-bind (answer level description)
          (boomer::classify-record-fault (make-condition absent))
        (is (eq :unclassified answer)
            "~S, absent from the table, answers ~S, expected :UNCLASSIFIED"
            absent answer)
        (is (eql boomer:+alert-level-fatal+ level)
            "~S, absent from the table, carries alert level ~S, expected fatal"
            absent level)
        (is (eql boomer:+alert-internal-error+ description)
            "~S, absent from the table, carries alert ~S, expected internal_error"
            absent description)))))

(test driver-misuse-answers-driver-fault-and-leaves-the-layer-as-it-was
  "Each misuse site of the frozen table, provoked, signals a condition the
   classifier answers :DRIVER-FAULT with no alert, and leaves the readiness
   report as it was.  The misuse that signalled a plain error or a type error
   still does, so a handler on either catches it.

   The control is a protocol fault from the feed, which the classifier answers
   with an alert and which fails the layer."
  (flet ((idle () (inbound-layer))
         (draining ()
           (let ((layer (outbound-layer (outbound-cipher))))
             (boomer::record-layer-submit-plaintext
              layer boomer::+content-type-application-data+ (counting-payload 40))
             layer)))
    (dolist (misuse
             (list
              (list "feed span" #'idle 'simple-error
                    (lambda (layer)
                      (boomer::record-layer-feed-ciphertext
                       layer (counting-payload 4) :start 3 :end 9)))
              (list "feed after end of file"
                    (lambda ()
                      (let ((layer (idle)))
                        (boomer::record-layer-note-transport-eof layer)
                        layer))
                    'simple-error
                    (lambda (layer)
                      (boomer::record-layer-feed-ciphertext layer (counting-payload 4))))
              (list "submit span" #'idle 'simple-error
                    (lambda (layer)
                      (boomer::record-layer-submit-plaintext
                       layer boomer::+content-type-application-data+
                       (counting-payload 2) :start 0 :end 5)))
              (list "take span" #'idle 'simple-error
                    (lambda (layer)
                      (boomer::record-layer-take-plaintext
                       layer (boomer::make-octet-vector 2) :start 1 :end 5)))
              (list "zero fragment limit"
                    (lambda ()
                      (let ((layer (boomer::make-record-layer nil :max-send-fragment 0)))
                        (boomer::record-layer-submit-plaintext
                         layer boomer::+content-type-application-data+
                         (counting-payload 4))
                        layer))
                    'simple-error
                    #'boomer::record-layer-pending-output)
              (list "alert level" #'idle 'simple-error
                    (lambda (layer) (boomer::record-layer-stage-alert layer 3 0)))
              (list "alert description" #'idle 'type-error
                    (lambda (layer) (boomer::record-layer-stage-alert layer 1 256)))
              (list "negative acknowledgement" #'draining 'type-error
                    (lambda (layer) (boomer::record-layer-ack-output layer -1)))
              (list "acknowledgement overrun" #'idle 'boomer:tls-record-error
                    (lambda (layer) (boomer::record-layer-ack-output layer 1)))
              (list "second submission" #'draining 'boomer:tls-record-error
                    (lambda (layer)
                      (boomer::record-layer-submit-plaintext
                       layer boomer::+content-type-application-data+
                       (counting-payload 4))))
              (list "submission after failure"
                    (lambda ()
                      (let ((layer (idle)))
                        (boomer::record-layer-stage-alert
                         layer boomer:+alert-level-fatal+ boomer:+alert-internal-error+)
                        layer))
                    'boomer:tls-record-error
                    (lambda (layer)
                      (boomer::record-layer-submit-plaintext
                       layer boomer::+content-type-application-data+
                       (counting-payload 4))))))
      (destructuring-bind (label setup still action) misuse
        (let* ((layer (funcall setup))
               (before (boomer::record-layer-readiness layer))
               (fault (handler-case (progn (funcall action layer) nil)
                        (error (condition) condition))))
          (is (typep fault still)
              "~A signals ~S, expected a ~S" label fault still)
          (multiple-value-bind (answer level description)
              (boomer::classify-record-fault fault)
            (is (equal '(:driver-fault nil nil) (list answer level description))
                "~A answers ~S, expected :DRIVER-FAULT with no alert"
                label (list answer level description)))
          (is (equal before (boomer::record-layer-readiness layer))
              "~A changes the readiness report from ~S to ~S"
              label before (boomer::record-layer-readiness layer))))))
  (let* ((layer (inbound-layer))
         (fault (fed-condition layer (record-octets 99 (counting-payload 3)))))
    (is (eq :alert (boomer::classify-record-fault fault))
        "A protocol fault from the feed is answered with an alert")
    (is (readiness-equal layer '(:failed))
        "A protocol fault from the feed fails the layer")))

;;;; Answering a fault: the sequence a driver runs, from feed to wire

(defun open-sealed-record (cipher wire)
  "The inner content type and plaintext of WIRE, one whole encrypted record, as
   (VALUES content-type plaintext), opened with CIPHER, the peer's copy of the
   sender's write keys."
  (multiple-value-bind (plaintext content-type)
      (boomer::tls13-decrypt-record cipher (subseq wire 5) (subseq wire 0 5))
    (values content-type plaintext)))

(defun drain-to-transport (layer)
  "Hand LAYER's outbound octets to a transport that takes all but the last
   octet of each record, then the last.  Returns every octet the transport
   received, and the readiness report taken one octet short of the end of the
   final record, or NIL when nothing was sent."
  (let ((received (make-array 0 :element-type '(unsigned-byte 8)
                                :adjustable t :fill-pointer 0))
        (short nil))
    (loop
      (multiple-value-bind (record start end) (boomer::record-layer-pending-output layer)
        (when (null record)
          (return))
        (loop for i from start below end
              do (vector-push-extend (aref record i) received))
        (boomer::record-layer-ack-output layer (- end start 1))
        (setf short (boomer::record-layer-readiness layer))
        (boomer::record-layer-ack-output layer 1)))
    (values (coerce received '(simple-array (unsigned-byte 8) (*))) short)))

(defun call-with-decrypt-signalling (condition-type thunk)
  "Call THUNK while record decryption signals CONDITION-TYPE in place of
   decrypting, and restore the decryption routine on exit, however THUNK exits.
   This is how a test raises a fault from inside the feed that no part of the
   library signals."
  (let ((original (fdefinition 'boomer::tls13-decrypt-record)))
    (unwind-protect
         (progn
           (setf (fdefinition 'boomer::tls13-decrypt-record)
                 (lambda (&rest arguments)
                   (declare (ignore arguments))
                   (error condition-type)))
           (funcall thunk))
      (setf (fdefinition 'boomer::tls13-decrypt-record) original))))

(defun faulted-handover-layer (wire &optional decrypt-signals)
  "A layer adopted from a fabricated stream and fed WIRE once, as
   (VALUES layer condition), where CONDITION is what the feed signalled.  With
   DECRYPT-SIGNALS, record decryption signals that condition type instead."
  (let ((layer (boomer::adopt-record-layer-from-tls-stream
                (make-handover-stream (boomer::octet-vector) 0))))
    (values layer
            (if decrypt-signals
                (call-with-decrypt-signalling
                 decrypt-signals (lambda () (fed-condition layer wire)))
                (fed-condition layer wire)))))

(test classified-fed-fault-reaches-the-transport-as-its-alert
  "The whole sequence a driver runs, through an adopted layer: a forged record is
   fed and fails authentication inside the feed; the driver catches the
   condition, classifies it, stages the alert the classifier names, and drains
   the layer to the transport.  The octets the transport receives are one
   record that the peer's copy of the write keys opens to a fatal
   bad_record_mac alert.  Along the way the feed refuses further ciphertext and
   the report reads (:FAILED :NEEDS-WRITE) until the last octet of the alert is
   acknowledged.

   The control is the same fault with no alert staged, which leaves the
   transport with no octets."
  (let ((forged (record-octets boomer::+content-type-application-data+
                               (counting-payload 24))))
    (multiple-value-bind (layer fault) (faulted-handover-layer forged)
      (is (typep fault 'boomer::tls-mac-error)
          "A forged record fails authentication inside the feed")
      (is (readiness-equal layer '(:failed))
          "The fault fails the layer, which owes nothing yet")
      (is (typep (fed-condition layer (counting-payload 4)) 'boomer::tls-record-layer-ended)
          "The feed refuses further ciphertext")
      (multiple-value-bind (answer level description)
          (boomer::classify-record-fault fault)
        (is (eq :alert answer))
        (is (eql boomer:+alert-level-fatal+ level))
        (is (eql boomer::+alert-bad-record-mac+ description))
        (when (and level description)
          (is (zerop (boomer::record-layer-stage-alert layer level description))
              "Nothing was submitted, so staging discards nothing")))
      (is (readiness-equal layer '(:failed :needs-write))
          "The staged alert is write interest")
      (multiple-value-bind (wire short) (drain-to-transport layer)
        (is (and short (null (set-exclusive-or short '(:failed :needs-write))))
            "One octet short of the end the alert is still owed, got ~S" short)
        (is (readiness-equal layer '(:failed))
            "With the alert drained the layer reads failed alone")
        (is (and (> (length wire) 5)
                 (= (aref wire 0) boomer::+content-type-application-data+)
                 (= (- (length wire) 5) (+ (* 256 (aref wire 3)) (aref wire 4))))
            "The transport receives exactly one record")
        (when (> (length wire) 5)
          (multiple-value-bind (content-type plaintext)
              (open-sealed-record (handover-cipher 3) wire)
            (is (eql boomer::+content-type-alert+ content-type)
                "The record on the transport is an alert")
            (is (equalp (boomer::octet-vector boomer:+alert-level-fatal+
                                              boomer::+alert-bad-record-mac+)
                        plaintext)
                "The alert on the transport is a fatal bad_record_mac")))))
    (multiple-value-bind (layer fault) (faulted-handover-layer forged)
      (is (typep fault 'boomer::tls-mac-error))
      (is (zerop (length (drain-to-transport layer)))
          "With no alert staged the transport receives no octets"))))

(test unlisted-fed-fault-reaches-the-transport-as-internal-error
  "The same sequence for a condition absent from the frozen table, raised from
   inside the feed: the classifier answers :UNCLASSIFIED and carries a fatal
   internal_error, the driver stages exactly what it was handed, and the
   octets the transport receives open to that alert.  Once the alert is staged
   the feed refuses further ciphertext and the report reads
   (:FAILED :NEEDS-WRITE) until the alert drains.

   The control is the same fault with no alert staged, which leaves the
   transport with no octets."
  (let ((record (sealed-record (handover-cipher 1) boomer::+content-type-application-data+
                             (counting-payload 6))))
    (is (null (find 'unlisted-record-fault (frozen-fault-table) :key #'second))
        "The fault raised is absent from the frozen table")
    (multiple-value-bind (layer fault) (faulted-handover-layer record 'unlisted-record-fault)
      (is (typep fault 'unlisted-record-fault)
          "The unlisted fault is raised from inside the feed")
      (multiple-value-bind (answer level description)
          (boomer::classify-record-fault fault)
        (is (eq :unclassified answer))
        (is (eql boomer:+alert-level-fatal+ level))
        (is (eql boomer:+alert-internal-error+ description))
        (when (and level description)
          (is (zerop (boomer::record-layer-stage-alert layer level description))
              "Nothing was submitted, so staging discards nothing")))
      (is (readiness-equal layer '(:failed :needs-write))
          "The staged alert fails the layer and is write interest")
      (is (typep (fed-condition layer (counting-payload 4)) 'boomer::tls-record-layer-ended)
          "The feed refuses further ciphertext")
      (multiple-value-bind (wire short) (drain-to-transport layer)
        (is (and short (null (set-exclusive-or short '(:failed :needs-write))))
            "One octet short of the end the alert is still owed, got ~S" short)
        (is (readiness-equal layer '(:failed))
            "With the alert drained the layer reads failed alone")
        (is (and (> (length wire) 5)
                 (= (- (length wire) 5) (+ (* 256 (aref wire 3)) (aref wire 4))))
            "The transport receives exactly one record")
        (when (> (length wire) 5)
          (multiple-value-bind (content-type plaintext)
              (open-sealed-record (handover-cipher 3) wire)
            (is (eql boomer::+content-type-alert+ content-type)
                "The record on the transport is an alert")
            (is (equalp (boomer::octet-vector boomer:+alert-level-fatal+
                                              boomer:+alert-internal-error+)
                        plaintext)
                "The alert on the transport is a fatal internal_error")))))
    (multiple-value-bind (layer fault) (faulted-handover-layer record 'unlisted-record-fault)
      (is (typep fault 'unlisted-record-fault))
      (is (zerop (length (drain-to-transport layer)))
          "With no alert staged the transport receives no octets"))))

(test any-fed-error-except-driver-misuse-fails-the-layer
  "A condition that is not a TLS-ERROR, raised from inside the feed, fails the
   layer before the stack unwinds: a handler reads :FAILED, the report after
   the unwind is (:FAILED), further ciphertext is refused, and a fatal alert can
   still be staged and drained to the transport.

   The control is a span outside the buffer, a driver fault, which leaves the
   layer established and still taking ciphertext."
  (let ((record (sealed-record (handover-cipher 1) boomer::+content-type-application-data+
                               (counting-payload 6)))
        (seen nil))
    (multiple-value-bind (layer fault)
        (let ((layer (boomer::adopt-record-layer-from-tls-stream
                      (make-handover-stream (boomer::octet-vector) 0))))
          (values layer
                  (call-with-decrypt-signalling
                   'unlisted-record-fault
                   (lambda ()
                     (handler-case
                         (handler-bind ((error (lambda (condition)
                                                 (declare (ignore condition))
                                                 (setf seen (boomer::record-layer-readiness layer)))))
                           (boomer::record-layer-feed-ciphertext layer record)
                           nil)
                       (error (condition) condition))))))
      (is (typep fault 'unlisted-record-fault)
          "The fault is raised from inside the feed")
      (is (not (typep fault 'boomer:tls-error))
          "The fault raised is not a TLS-ERROR")
      (is (member :failed seen)
          "A handler reads :FAILED before the stack unwinds, got ~S" seen)
      (is (readiness-equal layer '(:failed))
          "The fault fails the layer, which owes nothing yet")
      (is (typep (fed-condition layer (counting-payload 4)) 'boomer::tls-record-layer-ended)
          "The feed refuses further ciphertext")
      (is (zerop (boomer::record-layer-stage-alert
                  layer boomer:+alert-level-fatal+ boomer:+alert-internal-error+))
          "A fatal alert can still be staged")
      (is (readiness-equal layer '(:failed :needs-write)))
      (let ((sent (drain-to-transport layer)))
        (is (> (length sent) 5)
            "The staged alert reaches the transport")
        (when (> (length sent) 5)
          (is (equalp (list boomer::+content-type-alert+
                            (boomer::octet-vector boomer:+alert-level-fatal+
                                                  boomer:+alert-internal-error+))
                      (multiple-value-list (open-sealed-record (handover-cipher 3) sent)))
              "The octets on the transport are a fatal internal_error alert")))
      (is (readiness-equal layer '(:failed))
          "With the alert drained the layer reads failed alone")))
  (let* ((layer (boomer::adopt-record-layer-from-tls-stream
                 (make-handover-stream (boomer::octet-vector) 0)))
         (record (sealed-record (handover-cipher 1) boomer::+content-type-application-data+
                                (counting-payload 6)))
         (fault (handler-case (progn (boomer::record-layer-feed-ciphertext
                                      layer record :start 3 :end 900)
                                     nil)
                  (error (condition) condition))))
    (is (eq :driver-fault (boomer::classify-record-fault fault))
        "A span outside the buffer is a driver fault")
    (is (readiness-equal layer '(:established :needs-read))
        "A driver fault from the feed leaves the layer established")
    (is (= (length record) (boomer::record-layer-feed-ciphertext layer record))
        "After a driver fault the feed still takes a whole record")
    (is (= 6 (boomer::record-layer-plaintext-available layer))
        "After a driver fault the record's plaintext is held for the reader")))

;;;; Post-handshake messages on a layer with a SIDE

;;; The handshake objects below are built directly, carrying only the fields
;;; adoption reads.  The peer seals with its own copy of the layer's read keys,
;;; HANDOVER-CIPHER 1, one object per connection so its sequence numbers match
;;; the layer's.

(defun post-handshake-key-schedule ()
  "A key schedule holding distinct client and server application traffic
   secrets and a resumption master secret."
  (boomer::make-key-schedule
   :cipher-suite boomer:+tls-aes-128-gcm-sha256+
   :client-application-traffic-secret (boomer::make-octet-vector 32 :initial-element #x43)
   :server-application-traffic-secret (boomer::make-octet-vector 32 :initial-element #x53)
   :resumption-master-secret (boomer::make-octet-vector 32 :initial-element #x52)))

(defun post-handshake-stream (&key (side :client) partial (hostname "post-handshake.test"))
  "A finished stream for SIDE, :CLIENT or :SERVER, whose handshake object holds a
   key schedule and, on a client, the inputs caching a NewSessionTicket needs.
   PARTIAL, when non-NIL, is left in the stream's handshake reassembly buffer
   as the blocking reader leaves a message it has only part of."
  (let ((stream (make-handover-stream (boomer::octet-vector) 0))
        (schedule (post-handshake-key-schedule)))
    (when (eq side :server)
      (change-class stream 'boomer::tls-server-stream))
    (setf (boomer::tls-stream-handshake stream)
          (if (eq side :client)
              (boomer::make-client-handshake
               :hostname hostname
               :verified-hostname hostname
               :selected-cipher-suite boomer:+tls-aes-128-gcm-sha256+
               :key-schedule schedule
               :resumption-master-secret
               (boomer::key-schedule-resumption-master-secret schedule))
              (boomer::make-server-handshake
               :selected-cipher-suite boomer:+tls-aes-128-gcm-sha256+
               :key-schedule schedule)))
    (when partial
      (setf (boomer::tls-stream-handshake-message-buffer stream)
            (boomer::handshake-buffer-append nil partial)))
    stream))

(defun ticket-message (identity)
  "A whole NewSessionTicket handshake message, header included, carrying
   IDENTITY as its ticket."
  (boomer::wrap-handshake-message
   boomer::+handshake-new-session-ticket+
   (boomer::serialize-new-session-ticket
    (boomer::make-new-session-ticket :ticket-lifetime 7200
                                     :ticket-age-add #x01020304
                                     :ticket-nonce (boomer::octet-vector 0 1)
                                     :ticket identity
                                     :extensions nil))))

(defun cached-ticket-fields (hostname)
  "Every field of the ticket cached for HOSTNAME except its arrival time, or NIL
   when none is cached."
  (let ((ticket (boomer::session-ticket-cache-get hostname)))
    (and ticket
         (list (boomer::session-ticket-identity ticket)
               (boomer::session-ticket-resumption-master-secret ticket)
               (boomer::session-ticket-cipher-suite ticket)
               (boomer::session-ticket-lifetime ticket)
               (boomer::session-ticket-age-add ticket)
               (boomer::session-ticket-nonce ticket)
               (boomer::session-ticket-hostname ticket)
               (boomer::session-ticket-verified-hostname ticket)
               (boomer::session-ticket-max-early-data-size ticket)))))

(defun layer-slot-values (layer)
  "The value of every slot of LAYER."
  (mapcar (lambda (slot)
            (slot-value layer (sb-mop:slot-definition-name slot)))
          (sb-mop:class-slots (class-of layer))))

(defun feed-records (layer records)
  "Offer each of RECORDS to LAYER once, in order.  Returns the condition the
   first failing offer signals, or NIL when no offer signals."
  (dolist (record records nil)
    (let ((condition (fed-condition layer record)))
      (when condition
        (return condition)))))

(test adopted-layer-holds-its-own-copies-of-the-traffic-secrets
  "Adoption gives the layer the two application traffic secrets as fresh
   vectors.  Each is equal in content to the key schedule's and is not the
   schedule's own object, and filling it over in place leaves the schedule's
   unchanged.  No slot of the layer holds the key schedule, the handshake
   object, or any secret vector of the schedule.  The read secret is the
   peer's: the server's on a client and the client's on a server.

   The content comparison is the control for the identity checks: a layer
   holding no secret, or the wrong one, fails it."
  (dolist (side '(:client :server))
    (let* ((stream (post-handshake-stream :side side))
           (handshake (boomer::tls-stream-handshake stream))
           (schedule (boomer::tls-stream-get-key-schedule stream))
           (client-secret (boomer::key-schedule-client-application-traffic-secret schedule))
           (server-secret (boomer::key-schedule-server-application-traffic-secret schedule))
           (resumption (boomer::key-schedule-resumption-master-secret schedule))
           (layer (boomer::adopt-record-layer-from-tls-stream stream))
           (read (boomer::record-layer-read-traffic-secret layer))
           (write (boomer::record-layer-write-traffic-secret layer)))
      (is (equalp (if (eq side :client) server-secret client-secret) read)
          "On the ~(~A~) the layer's read secret has the peer's secret as its content" side)
      (is (equalp (if (eq side :client) client-secret server-secret) write)
          "On the ~(~A~) the layer's write secret has its own secret as its content" side)
      (is (and read (not (eq read client-secret)) (not (eq read server-secret)))
          "On the ~(~A~) the layer's read secret is a fresh vector" side)
      (is (and write (not (eq write client-secret)) (not (eq write server-secret)))
          "On the ~(~A~) the layer's write secret is a fresh vector" side)
      (let ((held (layer-slot-values layer)))
        (dolist (object (list schedule handshake client-secret server-secret resumption))
          (is (not (member object held :test #'eq))
              "On the ~(~A~) no slot of the layer holds the ~(~A~)" side (type-of object))))
      (when read (fill read 0))
      (when write (fill write 0))
      (is (equalp (boomer::make-octet-vector 32 :initial-element #x43) client-secret)
          "On the ~(~A~) the schedule's client secret is unchanged by the layer's copies" side)
      (is (equalp (boomer::make-octet-vector 32 :initial-element #x53) server-secret)
          "On the ~(~A~) the schedule's server secret is unchanged by the layer's copies" side))))

(test fragmented-ticket-is-cached-as-the-whole-ticket
  "A NewSessionTicket split across two records produces the same cache entry as
   the same ticket in one record, and as the blocking stream's servicing of it.
   A serviced record is not held for RECORD-LAYER-TAKE-MESSAGE, and
   RECORD-LAYER-TICKETS-CACHED counts the ticket.

   The control is the first of the two records alone: a truncated ticket is not
   cached, and the layer waits for the rest."
  (let* ((host "post-handshake.test")
         (message (ticket-message (boomer::octet-vector 7 7 7 7)))
         (head (subseq message 0 9))
         (tail (subseq message 9)))
    (flet ((adopted ()
             (boomer::session-ticket-cache-clear host)
             (boomer::adopt-record-layer-from-tls-stream (post-handshake-stream))))
      (unwind-protect
           (let ((blocking nil) (whole nil) (split nil))
             (boomer::session-ticket-cache-clear host)
             (boomer::tls-stream-process-new-session-ticket
              (post-handshake-stream)
              (boomer::handshake-message-body (boomer::parse-handshake-message message)))
             (setf blocking (cached-ticket-fields host))
             (is (not (null blocking))
                 "The blocking stream caches the ticket")
             (let ((layer (adopted))
                   (peer (handover-cipher 1)))
               (is (null (feed-records
                          layer (list (sealed-record peer boomer::+content-type-handshake+ message))))
                   "A ticket in one record is taken without a fault")
               (setf whole (cached-ticket-fields host))
               (is (eql 1 (boomer::record-layer-tickets-cached layer))
                   "A ticket in one record is counted")
               (is (not (boomer::record-layer-message-available-p layer))
                   "A serviced ticket is not held for the caller")
               (is (readiness-equal layer '(:established :needs-read))
                   "After a serviced ticket the layer wants ciphertext"))
             (let ((layer (adopted))
                   (peer (handover-cipher 1)))
               (is (null (feed-records
                          layer (list (sealed-record peer boomer::+content-type-handshake+ head))))
                   "The first part of a split ticket is taken without a fault")
               (is (null (cached-ticket-fields host))
                   "The first part alone caches nothing")
               (is (not (boomer::record-layer-message-available-p layer))
                   "The first part alone is not held for the caller")
               (is (null (feed-records
                          layer (list (sealed-record peer boomer::+content-type-handshake+ tail))))
                   "The rest of a split ticket is taken without a fault")
               (setf split (cached-ticket-fields host))
               (is (eql 1 (boomer::record-layer-tickets-cached layer))
                   "A split ticket is counted once"))
             (is (and whole (equalp blocking whole))
                 "A ticket in one record caches what the blocking stream caches")
             (is (and split (equalp whole split))
                 "A split ticket caches what the same ticket in one record caches")
             (let ((layer (adopted))
                   (peer (handover-cipher 1)))
               (feed-records layer (list (sealed-record peer boomer::+content-type-handshake+ head)))
               (is (null (cached-ticket-fields host))
                   "A truncated ticket caches nothing")
               (is (eql 0 (boomer::record-layer-tickets-cached layer))
                   "A truncated ticket is not counted")
               (is (readiness-equal layer '(:established :needs-read))
                   "A truncated ticket leaves the layer waiting for the rest")))
        (boomer::session-ticket-cache-clear host)))))

(test adoption-carries-a-partial-handshake-message
  "The part of a ticket the blocking stream read before the handover moves to the
   layer with the connection, and the rest, arriving after the handover, caches
   the whole ticket.  The stream keeps no partial message.  A handover that
   fails partway leaves the partial message on the stream.

   The control is a stream with nothing partial, handed only the rest of the
   ticket, which caches nothing."
  (let* ((host "post-handshake.test")
         (message (ticket-message (boomer::octet-vector 6 6 6 6)))
         (head (subseq message 0 9))
         (tail (subseq message 9))
         (expected nil))
    (unwind-protect
         (progn
           (boomer::session-ticket-cache-clear host)
           (boomer::tls-stream-process-new-session-ticket
            (post-handshake-stream)
            (boomer::handshake-message-body (boomer::parse-handshake-message message)))
           (setf expected (cached-ticket-fields host))
           (is (not (null expected))
               "The blocking stream caches the ticket")
           (boomer::session-ticket-cache-clear host)
           (let* ((stream (post-handshake-stream :partial head))
                  (layer (boomer::adopt-record-layer-from-tls-stream stream))
                  (peer (handover-cipher 1)))
             (is (null (boomer::tls-stream-handshake-message-buffer stream))
                 "The stream keeps no partial message after the handover")
             (is (null (feed-records
                        layer (list (sealed-record peer boomer::+content-type-handshake+ tail))))
                 "The rest of the ticket is taken without a fault")
             (is (equalp expected (cached-ticket-fields host))
                 "The carried part and the rest cache the whole ticket")
             (is (eql 1 (boomer::record-layer-tickets-cached layer))
                 "The completed ticket is counted"))
           (let ((stream (post-handshake-stream :partial head)))
             (setf (boomer::record-layer-read-cipher (boomer::tls-stream-record-layer stream)) nil)
             (signals error (boomer::adopt-record-layer-from-tls-stream stream))
             (is (equalp head (boomer::tls-stream-handshake-message-buffer stream))
                 "A failed handover leaves the partial message on the stream")
             (is (not (boomer::tls-stream-spent-p stream))
                 "A failed handover leaves the stream unspent"))
           (boomer::session-ticket-cache-clear host)
           (let* ((layer (boomer::adopt-record-layer-from-tls-stream (post-handshake-stream)))
                  (peer (handover-cipher 1)))
             (feed-records layer (list (sealed-record peer boomer::+content-type-handshake+ tail)))
             (is (null (cached-ticket-fields host))
                 "The rest of a ticket with no carried part caches nothing")
             (is (eql 0 (boomer::record-layer-tickets-cached layer))
                 "The rest of a ticket with no carried part is not counted")))
      (boomer::session-ticket-cache-clear host))))

(test post-handshake-messages-the-layer-does-not-service-fail-it
  "On a layer with a SIDE, a handshake message the layer does not service fails it
   with the condition the frozen table answers, and nothing is held for
   RECORD-LAYER-TAKE-MESSAGE.  The cases, each with its condition and alert:
     a KeyUpdate with request_update 2, TLS-KEY-UPDATE-REQUEST-INVALID,
     illegal_parameter;
     a CertificateRequest at a client, TLS-HANDSHAKE-ERROR, unexpected_message;
     a NewSessionTicket at a server, TLS-HANDSHAKE-ERROR, unexpected_message;
     a message over *MAX-HANDSHAKE-MESSAGE-SIZE*, TLS-HANDSHAKE-ERROR,
     unexpected_message;
     a malformed NewSessionTicket, TLS-DECODE-ERROR, decode_error;
     an empty handshake record, TLS-DECODE-ERROR, decode_error.

   The control is a well-formed NewSessionTicket at a client, which the layer
   services and stays established."
  (let ((host "post-handshake.test"))
    (unwind-protect
         (flet ((fed (side message)
                  (let ((layer (boomer::adopt-record-layer-from-tls-stream
                                (post-handshake-stream :side side)))
                        (peer (handover-cipher 1)))
                    (values (feed-records
                             layer (list (sealed-record peer boomer::+content-type-handshake+
                                                        message)))
                            layer))))
           (dolist (case `(("A KeyUpdate with request_update 2" :client
                            ,(boomer::wrap-handshake-message
                              boomer::+handshake-key-update+ (boomer::octet-vector 2))
                            boomer::tls-key-update-request-invalid 47)
                           ("A CertificateRequest at a client" :client
                            ,(boomer::wrap-handshake-message
                              boomer::+handshake-certificate-request+ (boomer::octet-vector 0 0 0))
                            boomer::tls-handshake-error 10)
                           ("A NewSessionTicket at a server" :server
                            ,(ticket-message (boomer::octet-vector 5))
                            boomer::tls-handshake-error 10)
                           ("An oversize message" :client
                            ,(boomer::octet-vector 4 1 0 0 0 0 0 0)
                            boomer::tls-handshake-error 10)
                           ("A malformed NewSessionTicket" :client
                            ,(boomer::octet-vector 4 0 0 3 7 8 9)
                            boomer::tls-decode-error 50)
                           ("An empty handshake record" :client
                            ,(boomer::octet-vector)
                            boomer::tls-decode-error 50)))
             (destructuring-bind (name side message condition-type description) case
               (multiple-value-bind (condition layer) (fed side message)
                 (is (and condition (eq condition-type (class-name (class-of condition))))
                     "~A signals ~S, got ~S" name condition-type condition)
                 (when condition
                   (is (equal (list :alert boomer:+alert-level-fatal+ description)
                              (multiple-value-list (boomer::classify-record-fault condition)))
                       "~A is answered with fatal alert ~D" name description))
                 (is (readiness-equal layer '(:failed))
                     "~A fails the layer" name)
                 (is (not (boomer::record-layer-message-available-p layer))
                     "~A is not held for the caller" name))))
           (boomer::session-ticket-cache-clear host)
           (multiple-value-bind (condition layer)
               (fed :client (ticket-message (boomer::octet-vector 5)))
             (is (null condition)
                 "A well-formed NewSessionTicket at a client signals nothing")
             (is (readiness-equal layer '(:established :needs-read))
                 "A well-formed NewSessionTicket at a client leaves the layer established")
             (is (not (null (cached-ticket-fields host)))
                 "A well-formed NewSessionTicket at a client is cached")))
      (boomer::session-ticket-cache-clear host))))

(defun run-record-tests ()
  "Run all record layer tests."
  (run! 'record-tests))
