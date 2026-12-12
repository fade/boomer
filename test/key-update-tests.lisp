;;; test/key-update-tests.lisp --- KeyUpdate on an adopted record layer
;;;
;;; SPDX-License-Identifier: MIT
;;;
;;; Copyright (C) 2026 Brian O'Reilly <fade@deepsky.com>
;;;
;;; KeyUpdate servicing on the fed path (RFC 8446 Section 4.6.3), the driver's
;;; rekey verb, and the write-key install moment.  The tests run in the record
;;; suite and use its fixtures.

(in-package #:boomer/test)

(in-suite record-tests)

;;;; The other end of an adopted layer

;;; A layer adopted from POST-HANDSHAKE-STREAM reads with HANDOVER-CIPHER 1 and
;;; writes with HANDOVER-CIPHER 3.  The peer seals with a copy of the first and
;;; opens with a copy of the second, and holds the traffic secret behind each
;;; direction, so it can advance either one as a KeyUpdate does.

(defstruct (rekey-peer (:constructor %make-rekey-peer))
  "The peer of an adopted layer: the cipher and traffic secret it seals with,
   and the cipher and traffic secret it opens with."
  seal seal-secret open open-secret)

(defun rekey-peer (side)
  "The peer of a layer adopted from (POST-HANDSHAKE-STREAM :SIDE SIDE)."
  (let ((client (boomer::make-octet-vector 32 :initial-element #x43))
        (server (boomer::make-octet-vector 32 :initial-element #x53)))
    (%make-rekey-peer :seal (handover-cipher 1)
                      :seal-secret (if (eq side :client) server client)
                      :open (handover-cipher 3)
                      :open-secret (if (eq side :client) client server))))

(defun advanced-cipher (secret)
  "The traffic secret one KeyUpdate generation after SECRET, and a cipher built
   from the keys it derives, as (VALUES cipher secret)."
  (let* ((suite boomer:+tls-aes-128-gcm-sha256+)
         (next (boomer::key-schedule-update-traffic-secret secret suite)))
    (multiple-value-bind (key iv) (boomer::derive-traffic-keys next suite)
      (values (boomer::make-aead suite key iv) next))))

(defun rekey-peer-advance (peer direction)
  "Advance PEER's DIRECTION, :SEAL or :OPEN, by one KeyUpdate generation.
   Returns PEER."
  (ecase direction
    (:seal (multiple-value-bind (cipher secret)
               (advanced-cipher (rekey-peer-seal-secret peer))
             (setf (rekey-peer-seal peer) cipher
                   (rekey-peer-seal-secret peer) secret)))
    (:open (multiple-value-bind (cipher secret)
               (advanced-cipher (rekey-peer-open-secret peer))
             (setf (rekey-peer-open peer) cipher
                   (rekey-peer-open-secret peer) secret))))
  peer)

(defun peer-sends (peer content-type body)
  "One whole record of CONTENT-TYPE carrying BODY, sealed by PEER."
  (sealed-record (rekey-peer-seal peer) content-type body))

(defun key-update-message (request)
  "A whole KeyUpdate handshake message whose request_update field is REQUEST."
  (boomer::wrap-handshake-message boomer::+handshake-key-update+
                                  (boomer::octet-vector request)))

(defun wire-records (octets)
  "OCTETS, a run of whole records, as a list holding one vector per record."
  (loop with at = 0
        while (< at (length octets))
        collect (let ((end (+ at 5 (boomer::decode-uint16 octets (+ at 3)))))
                  (prog1 (subseq octets at end)
                    (setf at end)))))

(defun key-update-record-p (content-type plaintext)
  "True when CONTENT-TYPE and PLAINTEXT are a record holding a KeyUpdate."
  (and (eql content-type boomer:+content-type-handshake+)
       (plusp (length plaintext))
       (eql (aref plaintext 0) boomer::+handshake-key-update+)))

(defun peer-opens (peer octets)
  "What PEER reads from OCTETS, a run of whole records the layer sent, as a list
   of (CONTENT-TYPE . PLAINTEXT) in order.  Reading a KeyUpdate advances PEER's
   opening direction, as a receiver does.  A record PEER cannot authenticate
   ends the list with :REJECTED."
  (let ((opened '()))
    (dolist (record (wire-records octets) (nreverse opened))
      (multiple-value-bind (content-type plaintext)
          (handler-case (open-sealed-record (rekey-peer-open peer) record)
            (boomer::tls-mac-error ()
              (push :rejected opened)
              (return (nreverse opened))))
        (push (cons content-type plaintext) opened)
        (when (key-update-record-p content-type plaintext)
          (rekey-peer-advance peer :open))))))

(defun opened-shape (opened)
  "OPENED, a list from PEER-OPENS, with each plaintext as a list of octets, so
   two such lists compare with EQUAL."
  (mapcar (lambda (entry)
            (if (consp entry) (cons (car entry) (coerce (cdr entry) 'list)) entry))
          opened))

(defun key-update-layer (&rest keys &key (side :client) &allow-other-keys)
  "A layer adopted from (POST-HANDSHAKE-STREAM :SIDE SIDE) with the other KEYS
   passed to the adoption, and its peer, as (VALUES layer peer)."
  (values (apply #'boomer::adopt-record-layer-from-tls-stream
                 (post-handshake-stream :side side)
                 (loop for (key value) on keys by #'cddr
                       unless (eq key :side) append (list key value)))
          (rekey-peer side)))

(defun text-octets (string)
  "STRING as octets, one per character."
  (map '(vector (unsigned-byte 8)) #'char-code string))

(defun drained-octets (layer &optional (accept 7))
  "Every octet LAYER hands out, drained to exhaustion at ACCEPT octets a round."
  (values (drain-outbound layer accept)))

(defun write-cipher (layer)
  "LAYER's current write cipher."
  (boomer::record-layer-write-cipher layer))

;;;; Receiving a KeyUpdate

(test key-update-not-requested-rekeys-the-read-side-and-sends-nothing
  "A KeyUpdate with update_not_requested advances the read traffic secret and
   installs read keys derived from it, on a client and on a server.  The record
   the peer seals after it authenticates and its payload is served.  Nothing is
   staged, and the write cipher is the one adopted.

   The control is a layer that never received the KeyUpdate: the same
   post-rekey record fails to authenticate."
  (dolist (side '(:client :server))
    (multiple-value-bind (layer peer) (key-update-layer :side side)
      (let ((writer (write-cipher layer)))
        (is (null (fed-condition layer (peer-sends peer boomer:+content-type-application-data+
                                                   (text-octets "before")))))
        (is (equalp (text-octets "before") (handover-drain layer)))
        (is (null (fed-condition layer (peer-sends peer boomer:+content-type-handshake+
                                                   (key-update-message 0))))
            "On the ~(~A~) a KeyUpdate with update_not_requested is serviced" side)
        (rekey-peer-advance peer :seal)
        (is (equalp (rekey-peer-seal-secret peer)
                    (boomer::record-layer-read-traffic-secret layer))
            "On the ~(~A~) the read traffic secret advanced one generation" side)
        (let ((after (peer-sends peer boomer:+content-type-application-data+
                                 (text-octets "after"))))
          (is (null (fed-condition layer after))
              "On the ~(~A~) a record sealed under the peer's new keys authenticates" side)
          (is (equalp (text-octets "after") (handover-drain layer)))
          (is (not (boomer:record-layer-output-pending-p layer))
              "On the ~(~A~) update_not_requested stages nothing" side)
          (is (readiness-equal layer '(:established :needs-read)))
          (is (eq writer (write-cipher layer))
              "On the ~(~A~) update_not_requested leaves the write cipher in place" side)
          (let ((unserviced (key-update-layer :side side)))
            (is (typep (fed-condition unserviced after) 'boomer::tls-mac-error)
                "On the ~(~A~) the post-rekey record fails on a layer still holding the old keys"
                side)))))))

(test key-update-requested-installs-write-keys-on-the-final-acknowledgement
  "A KeyUpdate with update_requested rekeys the read side and stages a
   KeyUpdate with update_not_requested.  That record is encrypted under the old
   write keys.  The new write keys are installed when its last octet is
   acknowledged, not before, and the next record is encrypted under them.

   The control is the response opened under the new keys, which fails to
   authenticate: an install at framing would produce exactly that record."
  (multiple-value-bind (layer peer) (key-update-layer)
    (let ((writer (write-cipher layer))
          (old-secret (copy-seq (boomer::record-layer-write-traffic-secret layer))))
      (is (null (fed-condition layer (peer-sends peer boomer:+content-type-handshake+
                                                 (key-update-message 1)))))
      (rekey-peer-advance peer :seal)
      (is (readiness-equal layer '(:established :needs-write :needs-read))
          "A KeyUpdate with update_requested leaves a response owed")
      (multiple-value-bind (record start end) (boomer:record-layer-pending-output layer)
        (is (eq writer (write-cipher layer))
            "Framing the response leaves the old write cipher installed")
        (boomer:record-layer-ack-output layer (- end start 1))
        (is (eq writer (write-cipher layer))
            "One octet short of the end of the response, the old write cipher is installed")
        (boomer:record-layer-ack-output layer 1)
        (is (not (eq writer (write-cipher layer)))
            "The final acknowledgement of the response installs a new write cipher")
        (is (equalp (nth-value 1 (advanced-cipher old-secret))
                    (boomer::record-layer-write-traffic-secret layer))
            "The write traffic secret advanced one generation")
        (is (typep (handler-case (open-sealed-record (advanced-cipher old-secret) record)
                     (error (condition) condition))
                   'boomer::tls-mac-error)
            "The response does not authenticate under the new write keys")
        (is (equal (opened-shape (list (cons boomer:+content-type-handshake+ (key-update-message 0))))
                   (opened-shape (peer-opens peer record)))
            "The peer reads the response under the old write keys as update_not_requested"))
      (boomer:record-layer-submit-plaintext layer boomer:+content-type-application-data+
                                            (text-octets "after"))
      (is (equal (opened-shape (list (cons boomer:+content-type-application-data+ (text-octets "after"))))
                 (opened-shape (peer-opens peer (drained-octets layer))))
          "The record after the response is read under the new write keys"))))

(test key-update-arriving-mid-drain-is-answered-at-the-next-record-boundary
  "A KeyUpdate with update_requested fed while an application submission is
   part way through its first record raises no in-flight refusal.  The response
   is framed once that record has drained, ahead of the submission's unframed
   records, which go out under the new keys.  The peer reads the application
   data intact.

   The control is the same KeyUpdate on an idle layer, where the response is the
   only record."
  (multiple-value-bind (layer peer) (key-update-layer :max-send-fragment 16)
    (let* ((payload (counting-payload 40))
           (head (progn
                   (boomer:record-layer-submit-plaintext
                    layer boomer:+content-type-application-data+ payload)
                   (multiple-value-bind (record start) (boomer:record-layer-pending-output layer)
                     (boomer:record-layer-ack-output layer 5)
                     (subseq record start (+ start 5)))))
           (fault (fed-condition layer (peer-sends peer boomer:+content-type-handshake+
                                                   (key-update-message 1))))
           (rest (handler-case (drained-octets layer)
                   (error (condition) condition))))
      (is (null fault)
          "A KeyUpdate fed mid-drain signals nothing")
      (is (typep rest 'vector)
          "Draining after a mid-drain KeyUpdate signals nothing: ~A" rest)
      (when (typep rest 'vector)
        (let ((opened (peer-opens peer (concatenate '(vector (unsigned-byte 8)) head rest))))
          (is (equal (opened-shape
                      (list (cons boomer:+content-type-application-data+ (subseq payload 0 16))
                            (cons boomer:+content-type-handshake+ (key-update-message 0))
                            (cons boomer:+content-type-application-data+ (subseq payload 16 32))
                            (cons boomer:+content-type-application-data+ (subseq payload 32))))
                     (opened-shape opened))
              "The peer reads the framed record, the response, then the rest of the submission")))))
  (multiple-value-bind (layer peer) (key-update-layer)
    (is (null (fed-condition layer (peer-sends peer boomer:+content-type-handshake+
                                               (key-update-message 1)))))
    (is (equal (opened-shape (list (cons boomer:+content-type-handshake+ (key-update-message 0))))
               (opened-shape (peer-opens peer (drained-octets layer))))
        "On an idle layer the response is the only record")))

;;;; A fatal alert and the pending install

(defun staged-key-update-response ()
  "A layer that has been fed a KeyUpdate with update_requested and holds the
   response unframed, its peer, and its write cipher, as
   (VALUES layer peer write-cipher)."
  (multiple-value-bind (layer peer) (key-update-layer)
    (let ((writer (write-cipher layer)))
      (fed-condition layer (peer-sends peer boomer:+content-type-handshake+
                                       (key-update-message 1)))
      (rekey-peer-advance peer :seal)
      (values layer peer writer))))

(test fatal-alert-after-an-acknowledged-key-update-goes-out-under-the-new-keys
  "A fatal alert staged once the response has been fully acknowledged is framed
   under the new write keys, and the peer, which rekeyed on reading the
   response, reads the alert."
  (multiple-value-bind (layer peer writer) (staged-key-update-response)
    (let ((response (drained-octets layer)))
      (is (not (eq writer (write-cipher layer))))
      (boomer:record-layer-stage-alert layer boomer:+alert-level-fatal+ boomer:+alert-internal-error+)
      (is (equal (opened-shape
                  (list (cons boomer:+content-type-handshake+ (key-update-message 0))
                        (cons boomer:+content-type-alert+ (boomer::octet-vector 2 80))))
                 (opened-shape
                  (peer-opens peer (concatenate '(vector (unsigned-byte 8))
                                                response (drained-octets layer)))))
          "The peer reads the response, then the alert under the new keys"))))

(test fatal-alert-staged-while-the-key-update-drains-follows-it-under-the-new-keys
  "A fatal alert staged while the response is framed and only partly
   acknowledged waits for the rest of it.  The final acknowledgement installs
   the new write keys, and the alert is framed after that, under them."
  (multiple-value-bind (layer peer writer) (staged-key-update-response)
    (multiple-value-bind (record start end) (boomer:record-layer-pending-output layer)
      (boomer:record-layer-ack-output layer (- end start 3))
      (boomer:record-layer-stage-alert layer boomer:+alert-level-fatal+ boomer:+alert-internal-error+)
      (is (eq writer (write-cipher layer))
          "Staging the alert mid-drain leaves the old write cipher installed")
      (is (readiness-equal layer '(:failed :needs-write)))
      (boomer:record-layer-ack-output layer 3)
      (is (not (eq writer (write-cipher layer)))
          "The final acknowledgement of the response installs the new write keys")
      (is (equal (opened-shape
                  (list (cons boomer:+content-type-handshake+ (key-update-message 0))
                        (cons boomer:+content-type-alert+ (boomer::octet-vector 2 80))))
                 (opened-shape
                  (peer-opens peer (concatenate '(vector (unsigned-byte 8))
                                                record (drained-octets layer)))))
          "The peer reads the response whole, then the alert under the new keys")
      (is (readiness-equal layer '(:failed))))))

(test fatal-alert-dropping-an-unframed-key-update-goes-out-under-the-old-keys
  "A fatal alert staged while the response is still unframed drops it.  The
   install never fires, and the alert goes out under the old write keys, which
   the peer, having received no KeyUpdate, still reads with."
  (multiple-value-bind (layer peer writer) (staged-key-update-response)
    (let ((secret (copy-seq (boomer::record-layer-write-traffic-secret layer))))
      (is (readiness-equal layer '(:established :needs-write :needs-read))
          "Before the alert the response is staged and the layer established")
      (is (eql 0 (boomer:record-layer-stage-alert layer boomer:+alert-level-fatal+
                                                  boomer:+alert-internal-error+)))
      (is (equal (opened-shape (list (cons boomer:+content-type-alert+ (boomer::octet-vector 2 80))))
                 (opened-shape (peer-opens peer (drained-octets layer))))
          "The peer reads only the alert, under the old keys")
      (is (eq writer (write-cipher layer))
          "A dropped response installs no write keys")
      (is (equalp secret (boomer::record-layer-write-traffic-secret layer))
          "A dropped response leaves the write traffic secret unchanged"))))

;;;; The install refusal

(test key-install-refuses-the-key-already-in-use
  "Installing a key equal to the one a direction already holds signals
   TLS-CRYPTO-ERROR and leaves that direction's cipher and sequence number as
   they were.  A rebuilt cipher restarts its sequence number, which on the write
   side reuses nonces.

   The control is a different key, which installs a fresh cipher at sequence
   number zero."
  (dolist (direction '(:read :write))
    (let* ((layer (key-update-layer))
           (current (if (eq direction :read)
                        (boomer::record-layer-read-cipher layer)
                        (write-cipher layer)))
           (suite boomer:+tls-aes-128-gcm-sha256+))
      (setf (boomer::aead-cipher-sequence-number current) 5)
      (is (typep (handler-case
                     (progn (boomer::record-layer-install-keys
                             layer direction (copy-seq (boomer::aead-cipher-key current))
                             (copy-seq (boomer::aead-cipher-implicit-nonce current)) suite)
                            nil)
                   (error (condition) condition))
                 'boomer::tls-crypto-error)
          "Installing the ~(~A~) key in use signals TLS-CRYPTO-ERROR" direction)
      (let ((held (if (eq direction :read)
                      (boomer::record-layer-read-cipher layer)
                      (write-cipher layer))))
        (is (eq current held)
            "A refused ~(~A~) install leaves the cipher in place" direction)
        (is (eql 5 (boomer::aead-cipher-sequence-number held))
            "A refused ~(~A~) install leaves the sequence number at 5" direction))
      (boomer::record-layer-install-keys layer direction
                                         (boomer::make-octet-vector 16 :initial-element 9)
                                         (boomer::make-octet-vector 12 :initial-element 9) suite)
      (let ((held (if (eq direction :read)
                      (boomer::record-layer-read-cipher layer)
                      (write-cipher layer))))
        (is (and (not (eq current held))
                 (eql 0 (boomer::aead-cipher-sequence-number held)))
            "A different ~(~A~) key installs a fresh cipher at sequence number zero"
            direction)))))

;;;; The key-update cap

(defun send-key-updates (layer peer n &optional (request 0))
  "Feed LAYER N KeyUpdates from PEER, advancing PEER's sealing keys after each.
   Returns the condition each feed signalled, NIL for none."
  (loop repeat n
        collect (prog1 (fed-condition layer (peer-sends peer boomer:+content-type-handshake+
                                                        (key-update-message request)))
                  (rekey-peer-advance peer :seal))))

(test key-update-cap-serves-the-last-and-refuses-the-next
  "With a key-update cap of 3, three consecutive KeyUpdates are serviced and the
   fourth signals TLS-RECORD-FLOOD of kind :KEY-UPDATES, answered with fatal
   unexpected_message rather than internal_error.  The refused KeyUpdate
   changes no key.  Under the default cap of 32, the thirty-second is serviced
   and the thirty-third refused.

   The control is non-empty application data after the third, which restarts
   the count, so three more are serviced."
  (multiple-value-bind (layer peer) (key-update-layer :max-key-updates 3)
    (is (every #'null (send-key-updates layer peer 3))
        "Three KeyUpdates under a cap of 3 are serviced")
    (let ((secret (copy-seq (boomer::record-layer-read-traffic-secret layer)))
          (fault (first (send-key-updates layer peer 1))))
      (is (typep fault 'boomer:tls-record-flood)
          "The fourth KeyUpdate under a cap of 3 signals TLS-RECORD-FLOOD")
      (when (typep fault 'boomer:tls-record-flood)
        (is (eq :key-updates (boomer:tls-record-flood-kind fault)))
        (is (eql 3 (boomer:tls-record-flood-limit fault)))
        (is (equal (list :alert boomer:+alert-level-fatal+ boomer::+alert-unexpected-message+)
                   (multiple-value-list (boomer:classify-record-fault fault)))
            "A key-update cap breach is answered with fatal unexpected_message"))
      (is (equalp secret (boomer::record-layer-read-traffic-secret layer))
          "The refused KeyUpdate leaves the read traffic secret unchanged")
      (is (readiness-equal layer '(:failed)))))
  (multiple-value-bind (layer peer) (key-update-layer :max-key-updates 3)
    (send-key-updates layer peer 3)
    (is (null (fed-condition layer (peer-sends peer boomer:+content-type-application-data+
                                               (text-octets "x")))))
    (handover-drain layer)
    (is (every #'null (send-key-updates layer peer 3))
        "After non-empty application data three more KeyUpdates are serviced")
    (is (readiness-equal layer '(:established :needs-read))))
  (multiple-value-bind (layer peer) (key-update-layer)
    (is (every #'null (send-key-updates layer peer 32))
        "Thirty-two KeyUpdates under the default cap are serviced")
    (let ((fault (first (send-key-updates layer peer 1))))
      (is (and (typep fault 'boomer:tls-record-flood)
               (eql 32 (boomer:tls-record-flood-limit fault)))
          "The thirty-third KeyUpdate under the default cap is refused"))))

(defun answered-key-update-rounds (layer peer n &optional (request-peer-update t))
  "Run N rounds on LAYER: stage a KeyUpdate with RECORD-LAYER-REQUEST-KEY-UPDATE
   and REQUEST-PEER-UPDATE, drain it to PEER, and feed LAYER a KeyUpdate from
   PEER with update_not_requested.  No application data passes either way.
   Returns the condition each feed of PEER's KeyUpdate signalled, NIL for none."
  (loop repeat n
        collect (progn
                  (boomer:record-layer-request-key-update
                   layer :request-peer-update request-peer-update)
                  (peer-opens peer (drained-octets layer))
                  (prog1 (fed-condition layer (peer-sends peer boomer:+content-type-handshake+
                                                          (key-update-message 0)))
                    (rekey-peer-advance peer :seal)))))

(test key-update-cap-ignores-replies-the-layer-requested
  "Thirty-three rounds in which the layer sends a KeyUpdate with
   update_requested and the peer answers with its own KeyUpdate, with no
   application data either way, are each serviced.  The peer's answer was
   requested, so it is not a flood, although the thirty-third answer is past the
   default cap of 32.

   The control is the same thirty-three rounds with update_not_requested, where
   the peer's KeyUpdates were not requested: the thirty-third is refused.
   KEY-UPDATE-CAP-SERVES-THE-LAST-AND-REFUSES-THE-NEXT covers thirty-three
   unsolicited KeyUpdates with nothing sent."
  (multiple-value-bind (layer peer) (key-update-layer)
    (let ((faults (answered-key-update-rounds layer peer 33)))
      (is (every #'null faults)
          "33 requested KeyUpdate replies: round ~D signalled ~A; check that a requested reply is not counted toward the cap"
          (1+ (or (position-if-not #'null faults) -1)) (find-if-not #'null faults)))
    (is (readiness-equal layer '(:established :needs-read))))
  (multiple-value-bind (layer peer) (key-update-layer)
    (let ((faults (answered-key-update-rounds layer peer 33 nil)))
      (is (every #'null (subseq faults 0 32))
          "Thirty-two unrequested KeyUpdates are serviced")
      (is (typep (nth 32 faults) 'boomer:tls-record-flood)
          "The thirty-third unrequested KeyUpdate is refused: ~A" (nth 32 faults)))))

(test key-update-cap-gives-no-headroom-for-requested-replies
  "Requested replies leave the count of unsolicited KeyUpdates where it was.
   After five rounds of update_requested answered by the peer, thirty-two
   unsolicited KeyUpdates are serviced and the thirty-third is refused."
  (multiple-value-bind (layer peer) (key-update-layer)
    (is (every #'null (answered-key-update-rounds layer peer 5)))
    (let* ((faults (send-key-updates layer peer 33))
           (served (subseq faults 0 32)))
      (is (every #'null served)
          "After five requested replies, unsolicited KeyUpdate ~D signalled ~A"
          (1+ (or (position-if-not #'null served) -1)) (find-if-not #'null served))
      (is (typep (nth 32 faults) 'boomer:tls-record-flood)
          "After five requested replies, the thirty-third unsolicited KeyUpdate is refused: ~A"
          (nth 32 faults)))))

;;;; KeyUpdates the layer refuses

(test key-update-with-an-out-of-range-request-is-refused-with-illegal-parameter
  "A KeyUpdate whose request_update is neither 0 nor 1 signals
   TLS-KEY-UPDATE-REQUEST-INVALID, answered with fatal illegal_parameter, and
   rekeys nothing.  Staged and drained, the alert reaches the peer under the old
   write keys.

   The control is a request_update of 0, which is serviced."
  (multiple-value-bind (layer peer) (key-update-layer)
    (let* ((secret (copy-seq (boomer::record-layer-read-traffic-secret layer)))
           (fault (fed-condition layer (peer-sends peer boomer:+content-type-handshake+
                                                   (key-update-message 2)))))
      (is (typep fault 'boomer::tls-key-update-request-invalid)
          "A request_update of 2 signals TLS-KEY-UPDATE-REQUEST-INVALID")
      (when fault
        (multiple-value-bind (answer level description) (boomer:classify-record-fault fault)
          (is (equal (list :alert 2 47) (list answer level description))
              "An out-of-range request_update is answered with fatal illegal_parameter")
          (when level
            (boomer:record-layer-stage-alert layer level description))))
      (is (equalp secret (boomer::record-layer-read-traffic-secret layer))
          "An out-of-range request_update leaves the read traffic secret unchanged")
      (is (equal (opened-shape (list (cons boomer:+content-type-alert+ (boomer::octet-vector 2 47))))
                 (opened-shape (peer-opens peer (drained-octets layer))))
          "The peer reads illegal_parameter under the old write keys")))
  (multiple-value-bind (layer peer) (key-update-layer)
    (is (null (fed-condition layer (peer-sends peer boomer:+content-type-handshake+
                                               (key-update-message 0))))
        "A request_update of 0 is serviced")))

(test key-update-not-at-the-end-of-its-record-fails-the-layer
  "A KeyUpdate followed by another message in the same record signals
   TLS-HANDSHAKE-ERROR, answered with fatal unexpected_message (RFC 8446
   Section 5.1), and rekeys nothing.  A wrong-length KeyUpdate signals
   TLS-DECODE-ERROR, answered with fatal decode_error.

   The control is a NewSessionTicket followed by a KeyUpdate in one record: the
   ticket is cached and the KeyUpdate serviced."
  (let ((host "post-handshake.test"))
    (unwind-protect
         (progn
           (boomer::session-ticket-cache-clear host)
           (multiple-value-bind (layer peer) (key-update-layer)
             (let* ((secret (copy-seq (boomer::record-layer-read-traffic-secret layer)))
                    (fault (fed-condition
                            layer (peer-sends peer boomer:+content-type-handshake+
                                              (concatenate '(vector (unsigned-byte 8))
                                                           (key-update-message 0)
                                                           (ticket-message (boomer::octet-vector 4)))))))
               (is (eq 'boomer::tls-handshake-error (and fault (class-name (class-of fault))))
                   "A KeyUpdate with a message after it in its record signals TLS-HANDSHAKE-ERROR")
               (when fault
                 (is (equal (list :alert 2 10)
                            (multiple-value-list (boomer:classify-record-fault fault)))))
               (is (equalp secret (boomer::record-layer-read-traffic-secret layer))
                   "A KeyUpdate not at the end of its record rekeys nothing")
               (is (readiness-equal layer '(:failed)))))
           (multiple-value-bind (layer peer) (key-update-layer)
             (let ((fault (fed-condition
                           layer (peer-sends peer boomer:+content-type-handshake+
                                             (boomer::wrap-handshake-message
                                              boomer::+handshake-key-update+
                                              (boomer::octet-vector 0 0))))))
               (is (eq 'boomer::tls-decode-error (and fault (class-name (class-of fault))))
                   "A KeyUpdate body of two octets signals TLS-DECODE-ERROR")
               (when fault
                 (is (equal (list :alert 2 50)
                            (multiple-value-list (boomer:classify-record-fault fault)))))))
           (multiple-value-bind (layer peer) (key-update-layer)
             (is (null (fed-condition
                        layer (peer-sends peer boomer:+content-type-handshake+
                                          (concatenate '(vector (unsigned-byte 8))
                                                       (ticket-message (boomer::octet-vector 4))
                                                       (key-update-message 0)))))
                 "A ticket and a KeyUpdate ending one record are serviced")
             (is (eql 1 (boomer:record-layer-tickets-cached layer)))
             (rekey-peer-advance peer :seal)
             (is (equalp (rekey-peer-seal-secret peer)
                         (boomer::record-layer-read-traffic-secret layer))
                 "The KeyUpdate ending the record advanced the read traffic secret")))
      (boomer::session-ticket-cache-clear host))))

(test key-update-on-a-layer-holding-no-traffic-secret-fails-it
  "A KeyUpdate fed to a layer that holds no read traffic secret signals
   TLS-POST-HANDSHAKE-UNSERVICED, answered with fatal internal_error.

   The control is the same KeyUpdate on a layer adopted with its secrets."
  (let* ((layer (boomer::adopt-record-layer-from-tls-stream
                 (make-handover-stream (boomer::octet-vector) 0)))
         (fault (fed-condition layer (sealed-record (handover-cipher 1)
                                                    boomer:+content-type-handshake+
                                                    (key-update-message 0)))))
    (is (null (boomer::record-layer-read-traffic-secret layer)))
    (is (typep fault 'boomer::tls-post-handshake-unserviced)
        "A KeyUpdate on a layer with no read traffic secret signals TLS-POST-HANDSHAKE-UNSERVICED")
    (when fault
      (is (equal (list :alert 2 80) (multiple-value-list (boomer:classify-record-fault fault)))))
    (is (readiness-equal layer '(:failed))))
  (multiple-value-bind (layer peer) (key-update-layer)
    (is (null (fed-condition layer (peer-sends peer boomer:+content-type-handshake+
                                               (key-update-message 0)))))))

;;;; The driver's rekey verb

(test driver-key-update-rekeys-the-write-side-after-acknowledgement
  "RECORD-LAYER-REQUEST-KEY-UPDATE stages a KeyUpdate carrying the request it
   was given, update_requested by default, and returns NIL.  The KeyUpdate goes
   out under the old write keys, the final acknowledgement installs new ones,
   and later records are read under them.  Called while a submission drains, it
   raises no in-flight refusal and the KeyUpdate is framed at the next record
   boundary.  A KeyUpdate already staged and unframed answers a peer's
   update_requested, so only one goes out."
  (dolist (case '((nil 0) (t 1) (:default 1)))
    (destructuring-bind (request expected) case
      (multiple-value-bind (layer peer) (key-update-layer)
        (let ((writer (write-cipher layer)))
          (is (null (if (eq request :default)
                        (boomer:record-layer-request-key-update layer)
                        (boomer:record-layer-request-key-update
                         layer :request-peer-update request))))
          (is (readiness-equal layer '(:established :needs-write :needs-read)))
          (is (eq writer (write-cipher layer)))
          (is (equal (opened-shape (list (cons boomer:+content-type-handshake+
                                               (key-update-message expected))))
                     (opened-shape (peer-opens peer (drained-octets layer))))
              "The KeyUpdate carries request_update ~D" expected)
          (is (not (eq writer (write-cipher layer)))
              "The drained KeyUpdate installs a new write cipher")
          (boomer:record-layer-submit-plaintext layer boomer:+content-type-application-data+
                                                (text-octets "after"))
          (is (equal (opened-shape (list (cons boomer:+content-type-application-data+
                                               (text-octets "after"))))
                     (opened-shape (peer-opens peer (drained-octets layer))))
              "The record after the KeyUpdate is read under the new write keys")))))
  (multiple-value-bind (layer peer) (key-update-layer :max-send-fragment 16)
    (let ((payload (counting-payload 40)))
      (boomer:record-layer-submit-plaintext layer boomer:+content-type-application-data+ payload)
      (multiple-value-bind (record start) (boomer:record-layer-pending-output layer)
        (boomer:record-layer-ack-output layer 5)
        (let* ((head (subseq record start (+ start 5)))
               (refusal (handler-case
                            (progn (boomer:record-layer-request-key-update
                                    layer :request-peer-update nil)
                                   nil)
                          (error (condition) condition))))
          (is (null refusal)
              "Requesting a KeyUpdate while a submission drains signals nothing")
          (is (equal (opened-shape
                      (list (cons boomer:+content-type-application-data+ (subseq payload 0 16))
                            (cons boomer:+content-type-handshake+ (key-update-message 0))
                            (cons boomer:+content-type-application-data+ (subseq payload 16 32))
                            (cons boomer:+content-type-application-data+ (subseq payload 32))))
                     (opened-shape (peer-opens peer (concatenate '(vector (unsigned-byte 8))
                                                                 head (drained-octets layer)))))
              "The KeyUpdate is framed at the next record boundary")))))
  (multiple-value-bind (layer peer) (key-update-layer)
    (boomer:record-layer-request-key-update layer :request-peer-update nil)
    (is (null (fed-condition layer (peer-sends peer boomer:+content-type-handshake+
                                               (key-update-message 1)))))
    (is (equal (opened-shape (list (cons boomer:+content-type-handshake+ (key-update-message 0))))
               (opened-shape (peer-opens peer (drained-octets layer))))
        "A staged KeyUpdate answers the peer's update_requested, and only one goes out")))

(test driver-key-update-is-refused-once-the-outbound-direction-ends
  "RECORD-LAYER-REQUEST-KEY-UPDATE signals TLS-RECORD-LAYER-ENDED, operation
   :KEY-UPDATE, once close_notify is staged or the layer has failed, and
   TLS-RECORD-LAYER-MISUSE on a layer holding no traffic secret.  A peer's
   update_requested after close_notify rekeys the read side and stages nothing.

   The control is the established layer of the previous test, which accepts."
  (flet ((refusal (layer)
           (handler-case (progn (boomer:record-layer-request-key-update layer) nil)
             (error (condition) condition))))
    (multiple-value-bind (layer peer) (key-update-layer)
      (boomer:record-layer-stage-alert layer boomer:+alert-level-warning+ boomer::+alert-close-notify+)
      (let ((fault (refusal layer)))
        (is (and (typep fault 'boomer:tls-record-layer-ended)
                 (eq :key-update (boomer:tls-record-layer-ended-operation fault))
                 (eq :close-notify (boomer:tls-record-layer-ended-cause fault)))
            "After close_notify a KeyUpdate request is refused: ~A" fault))
      (is (null (fed-condition layer (peer-sends peer boomer:+content-type-handshake+
                                                 (key-update-message 1))))
          "A peer's update_requested after close_notify is serviced")
      (rekey-peer-advance peer :seal)
      (is (equalp (rekey-peer-seal-secret peer) (boomer::record-layer-read-traffic-secret layer)))
      (is (equal (opened-shape (list (cons boomer:+content-type-alert+ (boomer::octet-vector 1 0))))
                 (opened-shape (peer-opens peer (drained-octets layer))))
          "After close_notify a peer's update_requested stages no response"))
    (let ((layer (key-update-layer)))
      (boomer:record-layer-stage-alert layer boomer:+alert-level-fatal+ boomer:+alert-internal-error+)
      (let ((fault (refusal layer)))
        (is (and (typep fault 'boomer:tls-record-layer-ended)
                 (eq :failed (boomer:tls-record-layer-ended-cause fault)))
            "After a fatal alert a KeyUpdate request is refused: ~A" fault)))
    (let ((fault (refusal (boomer::adopt-record-layer-from-tls-stream
                           (make-handover-stream (boomer::octet-vector) 0)))))
      (is (typep fault 'boomer:tls-record-layer-misuse)
          "A KeyUpdate request on a layer holding no traffic secret is driver misuse: ~A"
          fault))))

;;;; The key-update count on a blocking stream

(defun blocking-key-update-outcome (rounds &key sent)
  "Read with READ-BYTE from a finished blocking client stream whose transport
   supplies ROUNDS.  Each element of ROUNDS is a count of KeyUpdates, request
   0, that the server sends before one application-data record of one octet;
   each KeyUpdate is sealed under the server keys of its generation.  Before
   reading, the client calls TLS-REQUEST-KEY-UPDATE once for each element of
   SENT, with that element as :REQUEST-PEER-UPDATE.  Reads one octet per round.
   Returns (VALUES octets condition): the octets read before the first
   condition, as a list, and that condition or NIL."
  (let* ((stream (post-handshake-stream))
         (peer (rekey-peer :client))
         (records (loop for count in rounds
                        for index from 0
                        append (loop repeat count
                                     collect (prog1 (peer-sends peer boomer:+content-type-handshake+
                                                                (key-update-message 0))
                                               (rekey-peer-advance peer :seal)))
                        collect (peer-sends peer boomer:+content-type-application-data+
                                            (boomer::octet-vector (mod index 256)))))
         (in (flexi-streams:make-in-memory-input-stream (concatenated-octets records)))
         (out (flexi-streams:make-in-memory-output-stream))
         (octets '()))
    (setf (boomer::record-layer-stream (boomer::tls-stream-record-layer stream))
          (make-two-way-stream in out))
    (dolist (request-peer-update sent)
      (boomer:tls-request-key-update stream :request-peer-update request-peer-update))
    (handler-case (loop repeat (length rounds)
                        do (push (read-byte stream) octets))
      (error (condition)
        (return-from blocking-key-update-outcome (values (nreverse octets) condition))))
    (values (nreverse octets) nil)))

(test blocking-client-accepts-key-updates-separated-by-data-past-the-cap
  "On a finished blocking client stream, KeyUpdates separated by non-empty
   application data are serviced however many arrive in total: forty rounds of
   one KeyUpdate and one octet of data, and two rounds of thirty-two KeyUpdates
   and one octet, are each read whole.  Non-empty application data restarts the
   count of consecutive KeyUpdates, as on the fed path."
  (dolist (rounds (list (make-list 40 :initial-element 1) (list 32 32)))
    (multiple-value-bind (octets condition) (blocking-key-update-outcome rounds)
      (is (and (null condition)
               (equal (loop for index below (length rounds) collect index) octets))
          "~D round~:P, KeyUpdates per round ~{~D~^, ~}: signalled ~S after ~D octet~:P; check that non-empty application data resets the stream's key-update count"
          (length rounds) (remove-duplicates rounds) condition (length octets)))))

(test blocking-client-refuses-a-thirty-third-consecutive-key-update
  "On a finished blocking client stream, thirty-three KeyUpdates with no
   application data between them signal TLS-ERROR :TOO_MANY_KEY_UPDATES:, and
   no octet is read.

   The control is thirty-two, which are serviced, and the octet after them is
   read."
  (multiple-value-bind (octets condition) (blocking-key-update-outcome (list 33))
    (is (and (typep condition 'boomer:tls-error)
             (equal ":TOO_MANY_KEY_UPDATES:" (boomer:tls-error-message condition))
             (null octets))
        "33 consecutive KeyUpdates: signalled ~S, read ~S, expected :TOO_MANY_KEY_UPDATES: and nothing read"
        condition octets))
  (multiple-value-bind (octets condition) (blocking-key-update-outcome (list 32))
    (is (and (null condition) (equal '(0) octets))
        "32 consecutive KeyUpdates: signalled ~S, read ~S, expected the octet after them"
        condition octets)))

(test blocking-client-accepts-key-update-replies-it-requested-past-the-cap
  "On a finished blocking client stream that has sent thirty-three KeyUpdates
   with update_requested, the server's thirty-three KeyUpdates in reply, with no
   application data between them, are serviced and the octet after them is
   read.  A reply the client asked for is not a flood.

   The control sends the same thirty-three KeyUpdates with
   update_not_requested, so the server's thirty-three were not requested, and
   they signal :TOO_MANY_KEY_UPDATES:.  A second control shows requested replies
   give no headroom: after five requested, five replies and thirty-two
   unsolicited KeyUpdates are read past, and one more unsolicited is refused."
  (multiple-value-bind (octets condition)
      (blocking-key-update-outcome (list 33) :sent (make-list 33 :initial-element t))
    (is (and (null condition) (equal '(0) octets))
        "33 requested KeyUpdate replies: signalled ~S, read ~S, expected the octet after them; check that a requested reply is not counted toward the cap"
        condition octets))
  (multiple-value-bind (octets condition)
      (blocking-key-update-outcome (list 33) :sent (make-list 33 :initial-element nil))
    (is (and (typep condition 'boomer:tls-error)
             (equal ":TOO_MANY_KEY_UPDATES:" (boomer:tls-error-message condition))
             (null octets))
        "33 unrequested KeyUpdates: signalled ~S, read ~S, expected :TOO_MANY_KEY_UPDATES:"
        condition octets))
  (multiple-value-bind (octets condition)
      (blocking-key-update-outcome (list 37) :sent (make-list 5 :initial-element t))
    (is (and (null condition) (equal '(0) octets))
        "5 requested replies then 32 unsolicited KeyUpdates: signalled ~S, read ~S, expected the octet after them"
        condition octets))
  (multiple-value-bind (octets condition)
      (blocking-key-update-outcome (list 38) :sent (make-list 5 :initial-element t))
    (is (and (typep condition 'boomer:tls-error)
             (equal ":TOO_MANY_KEY_UPDATES:" (boomer:tls-error-message condition))
             (null octets))
        "5 requested replies then 33 unsolicited KeyUpdates: signalled ~S, read ~S, expected :TOO_MANY_KEY_UPDATES:"
        condition octets)))

(test adopted-layer-ignores-replies-the-blocking-stream-requested
  "A layer adopted from a blocking client stream that sent two KeyUpdates with
   update_requested, under a key-update cap of 3, services the server's two
   replies and three unsolicited KeyUpdates, and refuses a sixth.  The replies
   the stream was owed cross the adoption.

   The control adopts a stream that sent the two KeyUpdates with
   update_not_requested, where the fourth KeyUpdate is refused."
  (flet ((faults (request-peer-update)
           (let ((stream (post-handshake-stream))
                 (peer (rekey-peer :client)))
             (setf (boomer::record-layer-stream (boomer::tls-stream-record-layer stream))
                   (make-two-way-stream (flexi-streams:make-in-memory-input-stream
                                         (boomer::octet-vector))
                                        (flexi-streams:make-in-memory-output-stream)))
             (loop repeat 2
                   do (boomer:tls-request-key-update
                       stream :request-peer-update request-peer-update))
             (send-key-updates (boomer::adopt-record-layer-from-tls-stream
                                stream :max-key-updates 3)
                               peer 6))))
    (let ((requested (faults t)))
      (is (every #'null (subseq requested 0 5))
          "Two requested replies and three unsolicited KeyUpdates: KeyUpdate ~D signalled ~A; check that adoption carries the replies owed"
          (1+ (or (position-if-not #'null (subseq requested 0 5)) -1))
          (find-if-not #'null (subseq requested 0 5)))
      (is (typep (nth 5 requested) 'boomer:tls-record-flood)
          "The sixth KeyUpdate is refused: ~A" (nth 5 requested)))
    (let ((unrequested (faults nil)))
      (is (every #'null (subseq unrequested 0 3)))
      (is (typep (nth 3 unrequested) 'boomer:tls-record-flood)
          "With nothing requested, the fourth KeyUpdate is refused: ~A" (nth 3 unrequested)))))
