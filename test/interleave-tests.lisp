;;; test/interleave-tests.lisp --- Records between the fragments of a handshake message
;;;
;;; SPDX-License-Identifier: MIT
;;;
;;; Copyright (C) 2026 Brian O'Reilly <fade@deepsky.com>
;;;
;;; RFC 8446 Section 5.1: when a handshake message is split over two or more
;;; records, no other record may arrive between them.  Each site that
;;; reassembles handshake messages refuses such a record with
;;; TLS-HANDSHAKE-INTERLEAVED and a fatal unexpected_message alert.  The tests
;;; run in the record suite and use its fixtures.

(in-package #:boomer/test)

(in-suite record-tests)

;;;; Fixtures

(defun interleave-octets (list)
  "LIST as an octet vector."
  (coerce list '(simple-array (unsigned-byte 8) (*))))

(defun interleaved-cases ()
  "Each record kind fed between fragments, as (NAME CONTENT-TYPE BODY)."
  (list (list "application data"
              boomer::+content-type-application-data+ (interleave-octets '(1 2 3)))
        (list "a user_canceled warning alert"
              boomer::+content-type-alert+ (interleave-octets '(1 90)))
        (list "change_cipher_spec"
              boomer::+content-type-change-cipher-spec+ (interleave-octets '(1)))))

(defun interleaved-record (peer content-type body)
  "One record of CONTENT-TYPE carrying BODY as a peer sends it after the
   handshake: sealed by PEER, except change_cipher_spec, which is never
   encrypted."
  (if (= content-type boomer::+content-type-change-cipher-spec+)
      (record-octets content-type body)
      (sealed-record peer content-type body)))

(defun exact-class-p (condition class)
  "True when CONDITION is a direct instance of CLASS, a subclass not included."
  (and condition (eq class (class-name (class-of condition)))))

(defun concatenated-octets (records)
  "The octet vectors in RECORDS joined into one."
  (apply #'concatenate '(simple-array (unsigned-byte 8) (*)) records))

(defun fed-interleave-outcome (records-for)
  "Adopt a client layer and feed it, one offer each, the records RECORDS-FOR
   returns when called with the peer's cipher.  Returns a plist:
     :CONDITION  what the first failing offer signalled, or NIL;
     :FAILED     true when readiness is exactly (:FAILED);
     :HELD       the plaintext held for the reader, or else the message held
                 for RECORD-LAYER-TAKE-MESSAGE, or NIL;
     :TICKETS    RECORD-LAYER-TICKETS-CACHED;
     :CCS        the change_cipher_spec count;
     :ALERTS     the alert count."
  (let ((host "post-handshake.test"))
    (boomer::session-ticket-cache-clear host)
    (unwind-protect
         (let* ((layer (boomer::adopt-record-layer-from-tls-stream (post-handshake-stream)))
                (condition (feed-records layer (funcall records-for (handover-cipher 1))))
                (failed (readiness-equal layer '(:failed)))
                (ccs (boomer::record-layer-ccs-count layer))
                (alerts (boomer::record-layer-alert-count layer))
                (held (if (plusp (boomer::record-layer-plaintext-available layer))
                          (handover-drain layer)
                          (taken-message layer))))
           (list :condition condition
                 :failed failed
                 :held held
                 :tickets (boomer::record-layer-tickets-cached layer)
                 :ccs ccs
                 :alerts alerts))
      (boomer::session-ticket-cache-clear host))))

(defun blocking-interleave-outcome (records-for)
  "Call TLS-STREAM-FILL-BUFFER once on a finished client stream whose transport
   supplies the records RECORDS-FOR returns when called with the peer's cipher.
   Returns a plist:
     :CONDITION  what the call signalled, or NIL;
     :DELIVERED  the unread octets in the stream's input buffer;
     :WARNINGS   the stream's warning alert count;
     :CACHED     true when a ticket for the stream's host is cached;
     :WRITTEN    every octet the stream wrote to its transport."
  (let ((host "post-handshake.test"))
    (boomer::session-ticket-cache-clear host)
    (unwind-protect
         (let* ((stream (post-handshake-stream))
                (layer (boomer::tls-stream-record-layer stream))
                (in (flexi-streams:make-in-memory-input-stream
                     (concatenated-octets (funcall records-for (handover-cipher 1)))))
                (out (flexi-streams:make-in-memory-output-stream)))
           (setf (boomer::record-layer-stream layer) (make-two-way-stream in out))
           (let ((condition (handler-case (progn (boomer::tls-stream-fill-buffer stream) nil)
                              (error (e) e)))
                 (buffer (boomer::tls-stream-input-buffer stream)))
             (list :condition condition
                   :delivered (if buffer
                                  (subseq buffer (boomer::tls-stream-input-position stream))
                                  (interleave-octets '()))
                   :warnings (boomer::tls-stream-warning-alert-count stream)
                   :cached (not (null (cached-ticket-fields host)))
                   :written (flexi-streams:get-output-stream-sequence out))))
      (boomer::session-ticket-cache-clear host))))

(defun handshake-readers ()
  "Each handshake-phase read loop, as (NAME SIDE READER BUFFER).  READER takes a
   handshake object and returns the raw octets of the message it read; BUFFER
   reads the handshake object's reassembly buffer."
  (list (list "server-read-handshake-message" :server
              (lambda (hs) (nth-value 1 (boomer::server-read-handshake-message hs)))
              #'boomer::server-handshake-message-buffer)
        (list "read-raw-handshake-message" :client
              #'boomer::read-raw-handshake-message
              #'boomer::client-handshake-message-buffer)
        (list "read-handshake-message" :client
              (lambda (hs) (nth-value 1 (boomer::read-handshake-message hs :update-transcript nil)))
              #'boomer::client-handshake-message-buffer)))

(defun handshake-loop-outcome (side reader buffer records reads)
  "Call READER READS times on a fresh SIDE handshake object whose transport
   supplies RECORDS, unencrypted.  Returns a plist:
     :RESULTS  each call's return value, or the condition it signalled;
     :BUFFER   the reassembly buffer afterwards;
     :WRITTEN  every octet written to the transport."
  (let* ((in (flexi-streams:make-in-memory-input-stream (concatenated-octets records)))
         (out (flexi-streams:make-in-memory-output-stream))
         (rl (boomer::make-record-layer (make-two-way-stream in out)))
         (hs (if (eq side :server)
                 (boomer::make-server-handshake :record-layer rl)
                 (boomer::make-client-handshake :record-layer rl)))
         (results (loop repeat reads
                        collect (handler-case (funcall reader hs)
                                  (error (e) e)))))
    (list :results results
          :buffer (funcall buffer hs)
          :written (flexi-streams:get-output-stream-sequence out))))

(defun written-records (octets)
  "Each unencrypted record in OCTETS as (CONTENT-TYPE . BODY-AS-A-LIST)."
  (loop with at = 0
        while (< at (length octets))
        collect (let ((length (+ (ash (aref octets (+ at 3)) 8) (aref octets (+ at 4)))))
                  (prog1 (cons (aref octets at)
                               (coerce (subseq octets (+ at 5) (+ at 5 length)) 'list))
                    (incf at (+ 5 length))))))

;;;; Data phase, fed path

(defun fed-interleaved-cases ()
  "The shared cases, refused, and the alert shapes the fed path separates by the
   level octet alone, as (NAME CONTENT-TYPE BODY REFUSED).  A fatal alert is not
   refused; a warning or malformed alert is."
  (let ((alert boomer::+content-type-alert+))
    (append (mapcar (lambda (case) (append case (list t))) (interleaved-cases))
            (list (list "a fatal handshake_failure alert" alert (interleave-octets '(2 40)) nil)
                  (list "an alert of three octets" alert (interleave-octets '(2 40 0)) t)
                  (list "an alert of unknown level 3" alert (interleave-octets '(3 40)) t)))))

(test fed-layer-refuses-a-record-between-handshake-fragments
  "On an adopted layer, a record other than handshake between two fragments of
   one handshake message fails the layer with TLS-HANDSHAKE-INTERLEAVED,
   answered fatal unexpected_message.  The refused record is neither held nor
   counted, and the message is not serviced.  Application data, a user_canceled
   warning alert, change_cipher_spec, and a malformed alert are each refused.
   A fatal alert is held for the driver, as when no message is buffered.

   The controls vary only whether part of a message is buffered: the same
   record after a whole message is held, except change_cipher_spec, which is
   refused with TLS-HANDSHAKE-ERROR, and the same fragments with nothing
   between them complete the ticket."
  (let* ((message (ticket-message (boomer::octet-vector 7 7 7 7)))
         (head (subseq message 0 9))
         (tail (subseq message 9))
         (handshake boomer::+content-type-handshake+))
    (dolist (case (fed-interleaved-cases))
      (destructuring-bind (name content-type body refused) case
        (let ((busy (fed-interleave-outcome
                     (lambda (peer)
                       (list (sealed-record peer handshake head)
                             (interleaved-record peer content-type body)
                             (sealed-record peer handshake tail))))))
          (cond
            (refused
             (is (exact-class-p (getf busy :condition) 'boomer::tls-handshake-interleaved)
                 "Fed path, ~A between fragments: signalled ~S, expected TLS-HANDSHAKE-INTERLEAVED"
                 name (getf busy :condition))
             (when (getf busy :condition)
               (is (equal (list :alert boomer:+alert-level-fatal+ boomer:+alert-unexpected-message+)
                          (multiple-value-list
                           (boomer::classify-record-fault (getf busy :condition))))
                   "Fed path, ~A between fragments: answer is not fatal unexpected_message" name))
             (is (getf busy :failed)
                 "Fed path, ~A between fragments: layer not failed" name)
             (is (zerop (length (getf busy :held)))
                 "Fed path, ~A between fragments: record held for the reader" name)
             (is (and (zerop (getf busy :ccs)) (zerop (getf busy :alerts)))
                 "Fed path, ~A between fragments: record counted" name))
            (t
             (is (null (getf busy :condition))
                 "Fed path, ~A between fragments: signalled ~S, expected the alert held"
                 name (getf busy :condition))
             (is (not (getf busy :failed))
                 "Fed path, ~A between fragments: layer failed" name)
             (is (equalp body (getf busy :held))
                 "Fed path, ~A between fragments: held ~S, expected ~S"
                 name (getf busy :held) body)))
          (is (zerop (getf busy :tickets))
              "Fed path, ~A between fragments: ticket serviced" name))
        (let ((between (fed-interleave-outcome
                        (lambda (peer)
                          (list (sealed-record peer handshake message)
                                (interleaved-record peer content-type body))))))
          (if (= content-type boomer::+content-type-change-cipher-spec+)
              (is (and (exact-class-p (getf between :condition) 'boomer:tls-handshake-error)
                       (zerop (length (getf between :held))))
                  "Fed path, ~A after a whole message: signalled ~S, held ~S, expected TLS-HANDSHAKE-ERROR"
                  name (getf between :condition) (getf between :held))
              (progn
                (is (null (getf between :condition))
                    "Fed path, ~A after a whole message: signalled ~S"
                    name (getf between :condition))
                (is (equalp body (getf between :held))
                    "Fed path, ~A after a whole message: held ~S, expected ~S"
                    name (getf between :held) body)))
          (is (eql 1 (getf between :tickets))
              "Fed path, ~A after a whole message: ticket not serviced" name))))
    (let ((plain (fed-interleave-outcome
                  (lambda (peer)
                    (list (sealed-record peer handshake head)
                          (sealed-record peer handshake tail))))))
      (is (null (getf plain :condition))
          "Fed path, fragments alone: signalled ~S" (getf plain :condition))
      (is (eql 1 (getf plain :tickets))
          "Fed path, fragments alone: ticket not serviced"))))

(test fed-layer-refuses-change-cipher-spec-after-the-handshake
  "On an adopted layer, a change_cipher_spec record with nothing buffered fails
   the layer with TLS-HANDSHAKE-ERROR, answered fatal unexpected_message, and is
   neither held nor counted (RFC 8446 Section 5: no change_cipher_spec after the
   peer's Finished).

   The control is a layer with no SIDE, which holds the record for
   RECORD-LAYER-TAKE-MESSAGE and counts it."
  (let* ((ccs (record-octets boomer::+content-type-change-cipher-spec+ (interleave-octets '(1))))
         (adopted (fed-interleave-outcome (lambda (peer) (declare (ignore peer)) (list ccs)))))
    (is (exact-class-p (getf adopted :condition) 'boomer:tls-handshake-error)
        "Adopted layer, change_cipher_spec: signalled ~S, expected TLS-HANDSHAKE-ERROR"
        (getf adopted :condition))
    (when (getf adopted :condition)
      (is (equal (list :alert boomer:+alert-level-fatal+ boomer:+alert-unexpected-message+)
                 (multiple-value-list (boomer::classify-record-fault (getf adopted :condition))))
          "Adopted layer, change_cipher_spec: answer is not fatal unexpected_message"))
    (is (getf adopted :failed)
        "Adopted layer, change_cipher_spec: layer not failed")
    (is (and (zerop (length (getf adopted :held))) (zerop (getf adopted :ccs)))
        "Adopted layer, change_cipher_spec: held ~S, counted ~D"
        (getf adopted :held) (getf adopted :ccs))
    (let* ((layer (inbound-layer :read-cipher (inbound-cipher)))
           (condition (fed-condition layer ccs)))
      (is (and (null condition)
               (eql 1 (boomer::record-layer-ccs-count layer))
               (equalp (interleave-octets '(1)) (taken-message layer)))
          "Layer with no side, change_cipher_spec: signalled ~S, expected the record held and counted"
          condition))))

;;;; Data phase, blocking path

(test blocking-stream-refuses-a-record-between-handshake-fragments
  "On a finished blocking stream, a record other than handshake between two
   fragments of one handshake message signals TLS-HANDSHAKE-INTERLEAVED and
   writes one fatal unexpected_message alert.  Nothing is delivered to the
   reader, no warning alert is counted, and the message is not serviced.
   Application data, a user_canceled warning alert, and change_cipher_spec are
   each refused.

   The controls vary only whether part of a message is buffered.  After a whole
   message, application data is delivered, a user_canceled warning is skipped,
   and change_cipher_spec is refused with TLS-ERROR.  The same fragments with
   nothing between them complete the ticket."
  (let* ((message (ticket-message (boomer::octet-vector 7 7 7 7)))
         (head (subseq message 0 9))
         (tail (subseq message 9))
         (handshake boomer::+content-type-handshake+)
         (data boomer::+content-type-application-data+)
         (last-data (interleave-octets '(9))))
    (dolist (case (interleaved-cases))
      (destructuring-bind (name content-type body) case
        (let* ((busy (blocking-interleave-outcome
                      (lambda (peer)
                        (list (sealed-record peer handshake head)
                              (interleaved-record peer content-type body)
                              (sealed-record peer handshake tail)
                              (sealed-record peer data last-data)))))
               (written (getf busy :written)))
          (is (exact-class-p (getf busy :condition) 'boomer::tls-handshake-interleaved)
              "Blocking path, ~A between fragments: signalled ~S, expected TLS-HANDSHAKE-INTERLEAVED"
              name (getf busy :condition))
          (is (and (> (length written) 5)
                   (= (length written) (+ 5 (ash (aref written 3) 8) (aref written 4)))
                   (equalp (list boomer::+content-type-alert+
                                 (interleave-octets (list boomer:+alert-level-fatal+
                                                          boomer:+alert-unexpected-message+)))
                           (multiple-value-list (open-sealed-record (handover-cipher 3) written))))
              "Blocking path, ~A between fragments: wrote ~S, expected one fatal unexpected_message alert"
              name written)
          (is (zerop (length (getf busy :delivered)))
              "Blocking path, ~A between fragments: octets delivered" name)
          (is (zerop (getf busy :warnings))
              "Blocking path, ~A between fragments: warning alert counted" name)
          (is (not (getf busy :cached))
              "Blocking path, ~A between fragments: ticket serviced" name))
        (let ((between (blocking-interleave-outcome
                        (lambda (peer)
                          (list (sealed-record peer handshake message)
                                (interleaved-record peer content-type body)
                                (sealed-record peer data last-data))))))
          (is (getf between :cached)
              "Blocking path, ~A after a whole message: ticket not serviced" name)
          (if (= content-type boomer::+content-type-change-cipher-spec+)
              (is (exact-class-p (getf between :condition) 'boomer:tls-error)
                  "Blocking path, ~A after a whole message: signalled ~S, expected TLS-ERROR"
                  name (getf between :condition))
              (is (and (null (getf between :condition))
                       (equalp (if (= content-type data) body last-data)
                               (getf between :delivered)))
                  "Blocking path, ~A after a whole message: signalled ~S, delivered ~S"
                  name (getf between :condition) (getf between :delivered))))))
    (let ((plain (blocking-interleave-outcome
                  (lambda (peer)
                    (list (sealed-record peer handshake head)
                          (sealed-record peer handshake tail)
                          (sealed-record peer data last-data))))))
      (is (and (null (getf plain :condition))
               (getf plain :cached)
               (equalp last-data (getf plain :delivered)))
          "Blocking path, fragments alone: signalled ~S, cached ~S, delivered ~S"
          (getf plain :condition) (getf plain :cached) (getf plain :delivered)))))

;;;; Handshake phase, the three read loops

(test handshake-read-loops-refuse-a-record-between-fragments
  "In each handshake-phase read loop, a record other than handshake between two
   fragments of one handshake message signals TLS-HANDSHAKE-INTERLEAVED and
   writes one fatal unexpected_message alert, and the reassembly buffer keeps
   only the first fragment.  Application data, a user_canceled warning alert,
   and change_cipher_spec are each refused.

   The controls vary only whether part of a message is buffered.  Between two
   whole messages, change_cipher_spec is dropped and both messages are read,
   while application data and a user_canceled warning are refused with
   TLS-HANDSHAKE-ERROR and no alert from the loop.  The same fragments with
   nothing between them read the whole message."
  (let* ((message (boomer::wrap-handshake-message boomer::+handshake-finished+
                                                  (counting-payload 32)))
         (head (subseq message 0 10))
         (tail (subseq message 10))
         (handshake boomer::+content-type-handshake+)
         (alert (record-octets boomer::+content-type-alert+
                               (interleave-octets (list boomer:+alert-level-fatal+
                                                        boomer:+alert-unexpected-message+)))))
    (dolist (reader-case (handshake-readers))
      (destructuring-bind (reader-name side reader buffer) reader-case
        (dolist (case (interleaved-cases))
          (destructuring-bind (name content-type body) case
            (let ((busy (handshake-loop-outcome
                         side reader buffer
                         (list (record-octets handshake head)
                               (record-octets content-type body)
                               (record-octets handshake tail))
                         1)))
              (is (exact-class-p (first (getf busy :results)) 'boomer::tls-handshake-interleaved)
                  "~A, ~A between fragments: returned ~S, expected TLS-HANDSHAKE-INTERLEAVED"
                  reader-name name (first (getf busy :results)))
              (is (equalp alert (getf busy :written))
                  "~A, ~A between fragments: wrote ~S, expected one fatal unexpected_message alert"
                  reader-name name (getf busy :written))
              (is (equalp head (getf busy :buffer))
                  "~A, ~A between fragments: buffer holds ~S, expected the first fragment"
                  reader-name name (getf busy :buffer)))
            (let* ((between (handshake-loop-outcome
                             side reader buffer
                             (list (record-octets handshake message)
                                   (record-octets content-type body)
                                   (record-octets handshake message))
                             2))
                   (results (getf between :results)))
              (is (equalp message (first results))
                  "~A, ~A between whole messages: first read returned ~S"
                  reader-name name (first results))
              (if (= content-type boomer::+content-type-change-cipher-spec+)
                  (is (equalp message (second results))
                      "~A, ~A between whole messages: second read returned ~S, expected the message"
                      reader-name name (second results))
                  (is (exact-class-p (second results) 'boomer:tls-handshake-error)
                      "~A, ~A between whole messages: second read returned ~S, expected TLS-HANDSHAKE-ERROR"
                      reader-name name (second results)))
              (is (zerop (length (getf between :written)))
                  "~A, ~A between whole messages: wrote ~S"
                  reader-name name (getf between :written)))))
        (let ((plain (handshake-loop-outcome
                      side reader buffer
                      (list (record-octets handshake head)
                            (record-octets handshake tail))
                      1)))
          (is (equalp message (first (getf plain :results)))
              "~A, fragments alone: returned ~S, expected the message"
              reader-name (first (getf plain :results))))))))

(defun client-alerts-after-records (records)
  "Run PERFORM-CLIENT-HANDSHAKE over a transport that supplies RECORDS,
   unencrypted.  Returns the condition it signals, or NIL, and the body of each
   alert record the client wrote, as a list of octet lists."
  (let* ((in (flexi-streams:make-in-memory-input-stream (concatenated-octets records)))
         (out (flexi-streams:make-in-memory-output-stream))
         (rl (boomer::make-record-layer (make-two-way-stream in out)))
         (condition (handler-case
                        (progn (boomer::perform-client-handshake
                                rl :hostname "localhost" :verify-mode boomer:+verify-none+)
                               nil)
                      (error (e) e))))
    (values condition
            (loop for (type . body) in (written-records
                                        (flexi-streams:get-output-stream-sequence out))
                  when (= type boomer::+content-type-alert+)
                    collect body))))

(test client-answers-an-interleaved-server-hello-with-one-alert
  "A change_cipher_spec record between two fragments of the ServerHello ends the
   client handshake with TLS-HANDSHAKE-INTERLEAVED and exactly one alert, fatal
   unexpected_message.

   The control is application data before any ServerHello octet, which is
   refused with TLS-HANDSHAKE-ERROR and answered with decode_error as before."
  (let* ((handshake boomer::+content-type-handshake+)
         (head (interleave-octets '(2 0 0 80 3 3 0 0 0 0)))
         (tail (boomer::make-octet-vector 74)))
    (multiple-value-bind (condition alerts)
        (client-alerts-after-records
         (list (record-octets handshake head)
               (record-octets boomer::+content-type-change-cipher-spec+ (interleave-octets '(1)))
               (record-octets handshake tail)))
      (is (exact-class-p condition 'boomer::tls-handshake-interleaved)
          "Client, change_cipher_spec inside the ServerHello: signalled ~S, expected TLS-HANDSHAKE-INTERLEAVED"
          condition)
      (is (equal (list (list boomer:+alert-level-fatal+ boomer:+alert-unexpected-message+)) alerts)
          "Client, change_cipher_spec inside the ServerHello: wrote alerts ~S, expected one fatal unexpected_message"
          alerts))
    (multiple-value-bind (condition alerts)
        (client-alerts-after-records
         (list (record-octets boomer::+content-type-application-data+ (interleave-octets '(1 2 3)))))
      (is (exact-class-p condition 'boomer:tls-handshake-error)
          "Client, application data before the ServerHello: signalled ~S, expected TLS-HANDSHAKE-ERROR"
          condition)
      (is (equal (list (list boomer:+alert-level-fatal+ boomer:+alert-decode-error+)) alerts)
          "Client, application data before the ServerHello: wrote alerts ~S, expected one fatal decode_error"
          alerts))))

;;;; Data phase, inner content type of a protected record

(defun sideless-layer-outcome (content-type body)
  "Feed one record, BODY sealed with inner type CONTENT-TYPE, to a keyed layer
   with no SIDE.  Returns the same plist as FED-INTERLEAVE-OUTCOME, without
   :TICKETS."
  (let* ((layer (inbound-layer :read-cipher (inbound-cipher)))
         (condition (fed-condition layer (sealed-record (inbound-cipher) content-type body)))
         (failed (readiness-equal layer '(:failed)))
         (ccs (boomer::record-layer-ccs-count layer))
         (alerts (boomer::record-layer-alert-count layer))
         (held (if (plusp (boomer::record-layer-plaintext-available layer))
                   (handover-drain layer)
                   (taken-message layer))))
    (list :condition condition :failed failed :held held :ccs ccs :alerts alerts)))

(test fed-layer-refuses-a-protected-change-cipher-spec-and-an-unknown-inner-type
  "On an adopted layer and on a keyed layer with no SIDE, an encrypted record
   whose inner type is change_cipher_spec (20), or is not alert, handshake, or
   application_data (24 and 99 here), fails the layer with TLS-HANDSHAKE-ERROR.
   The message begins :UNEXPECTED_RECORD:, the answer is fatal
   unexpected_message, and nothing is held for RECORD-LAYER-TAKE-MESSAGE or the
   plaintext reader (RFC 8446 Section 5).

   The control is an encrypted user_canceled warning alert on the same layers,
   which is held for RECORD-LAYER-TAKE-MESSAGE and fails nothing."
  (let ((body (interleave-octets '(1)))
        (alert (interleave-octets '(1 90))))
    (dolist (layer-kind '(:adopted :no-side))
      (flet ((outcome (content-type body)
               (if (eq layer-kind :adopted)
                   (fed-interleave-outcome
                    (lambda (peer) (list (sealed-record peer content-type body))))
                   (sideless-layer-outcome content-type body))))
        (dolist (content-type (list boomer::+content-type-change-cipher-spec+ 24 99))
          (let* ((result (outcome content-type body))
                 (condition (getf result :condition)))
            (is (exact-class-p condition 'boomer:tls-handshake-error)
                "~A layer, protected inner type ~D: signalled ~S, expected TLS-HANDSHAKE-ERROR"
                layer-kind content-type condition)
            (when (typep condition 'boomer:tls-error)
              (is (eql 0 (search ":UNEXPECTED_RECORD:" (or (boomer::tls-error-message condition) "")))
                  "~A layer, protected inner type ~D: message ~S does not begin :UNEXPECTED_RECORD:"
                  layer-kind content-type (boomer::tls-error-message condition))
              (is (equal (list :alert boomer:+alert-level-fatal+ boomer:+alert-unexpected-message+)
                         (multiple-value-list (boomer::classify-record-fault condition)))
                  "~A layer, protected inner type ~D: answer is not fatal unexpected_message"
                  layer-kind content-type))
            (is (getf result :failed)
                "~A layer, protected inner type ~D: layer not failed" layer-kind content-type)
            (is (and (zerop (length (getf result :held))) (zerop (getf result :ccs)))
                "~A layer, protected inner type ~D: held ~S, change_cipher_spec counted ~D"
                layer-kind content-type (getf result :held) (getf result :ccs))))
        (let ((control (outcome boomer::+content-type-alert+ alert)))
          (is (and (null (getf control :condition))
                   (not (getf control :failed))
                   (equalp alert (getf control :held)))
              "~A layer, protected warning alert: signalled ~S, held ~S, expected the alert held"
              layer-kind (getf control :condition) (getf control :held)))))))
