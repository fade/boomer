;;; test/resumption-interop-tests.lisp --- Session resumption interop tests
;;;
;;; SPDX-License-Identifier: MIT
;;;
;;; Copyright (C) 2026 Anthony Green <green@moxielogic.com>
;;;
;;; Regression tests for TLS 1.3 session resumption (PSK) against a real
;;; OpenSSL server.  These exist because two binder bugs shipped in the
;;; past despite the RFC 8448 vector tests passing:
;;;
;;; 1. (fixed in 1.11.0) The binder transcript was built by truncating the
;;;    ClientHello body before wrapping it in a handshake header, so the
;;;    header length field covered the truncated length instead of the
;;;    original one (RFC 8446 Section 4.2.11.2).
;;;
;;; 2. The binder transcript for a ClientHello sent in response to a
;;;    HelloRetryRequest omitted the message_hash(ClientHello1) and
;;;    HelloRetryRequest prefix.  Because boomer offers only an
;;;    X25519MLKEM768 key share, every server without ML-KEM support
;;;    triggers HRR, so resumption against such servers always failed.
;;;    Servers reject the bad binder with illegal_parameter (the alert
;;;    RFC 8446 prescribes; OpenSSL uses decrypt_error).
;;;
;;; Both bugs are invisible to loopback (boomer to boomer) testing
;;; when client and server share the same wrong transcript computation,
;;; and invisible to vector tests that feed COMPUTE-BINDER a precomputed
;;; hash.  Only interop with a foreign stack catches them, hence these
;;; tests.  They are skipped when the openssl CLI is unavailable.

(in-package #:boomer/test)

(def-suite resumption-interop-tests
  :description "TLS 1.3 session resumption interop against OpenSSL s_server")

(in-suite resumption-interop-tests)

(defvar *resumption-test-port* 14430
  "Base port for resumption interop test servers.")

(defun openssl-tls13-available-p ()
  "Return T if an openssl CLI with TLS 1.3 s_server support is available."
  (handler-case
      (let ((version (uiop:run-program '("openssl" "version")
                                       :output '(:string :stripped t)
                                       :ignore-error-status t)))
        (and version (search "OpenSSL" version) t))
    (error () nil)))

(defun make-resumption-test-cert (dir)
  "Generate a throwaway self-signed cert/key pair in DIR.
   Returns (values cert-path key-path)."
  (let ((cert (merge-pathnames "cert.pem" dir))
        (key (merge-pathnames "key.pem" dir)))
    (uiop:run-program
     (list "openssl" "req" "-x509" "-newkey" "rsa:2048"
           "-keyout" (namestring key) "-out" (namestring cert)
           "-days" "1" "-nodes" "-subj" "/CN=localhost"
           "-addext" "subjectAltName=DNS:localhost")
     :error-output nil)
    (values cert key)))

(defun wait-for-port (port &key (timeout 10))
  "Wait until a TCP connection to localhost:PORT succeeds."
  (loop repeat (* timeout 10)
        do (handler-case
               (let ((s (usocket:socket-connect "localhost" port)))
                 (usocket:socket-close s)
                 (return t))
             (error () (sleep 0.1)))
        finally (return nil)))

(defun call-with-openssl-s-server (port extra-args body-fn &key interactive)
  "Run BODY-FN with an openssl s_server listening on PORT.
   EXTRA-ARGS is a list of additional s_server command line arguments.

   By default s_server answers HTTP requests (-www) and BODY-FN takes no
   arguments.  With INTERACTIVE, s_server runs without -www: it writes the
   application data it receives to standard output and sends each line written
   to its standard input, and a line holding only k or K sends a KeyUpdate with
   update_not_requested or update_requested.  BODY-FN then takes the process,
   whose input stream accepts those lines, and the pathname of the file
   collecting its standard output."
  (let ((dir (uiop:ensure-directory-pathname
              (format nil "~Aboomer-resumption-test-~D/"
                      (uiop:temporary-directory) port))))
    (ensure-directories-exist dir)
    (unwind-protect
         (multiple-value-bind (cert key) (make-resumption-test-cert dir)
           (let* ((output (merge-pathnames "s_server.out" dir))
                  (process (uiop:launch-program
                            (append (list "openssl" "s_server"
                                          "-accept" (format nil "~D" port)
                                          "-cert" (namestring cert)
                                          "-key" (namestring key)
                                          "-tls1_3")
                                    (unless interactive (list "-www"))
                                    extra-args)
                            :input (if interactive :stream nil)
                            :output (if interactive (namestring output) nil)
                            :if-output-exists :supersede
                            :error-output nil)))
             (unwind-protect
                  (progn
                    (unless (wait-for-port port)
                      (error "openssl s_server did not start on port ~D" port))
                    (if interactive
                        (funcall body-fn process output)
                        (funcall body-fn)))
               (ignore-errors (uiop:terminate-process process :urgent t))
               (ignore-errors (uiop:wait-process process)))))
      (ignore-errors (uiop:delete-directory-tree
                      dir :validate t :if-does-not-exist :ignore)))))

(defun resumption-test-connect (port)
  "Connect to localhost:PORT with boomer, issue an HTTP request, and read
   the response (which also drains NewSessionTicket messages).  Returns the
   client handshake object on success, signals on failure."
  (let ((socket (usocket:socket-connect "localhost" port
                                        :element-type '(unsigned-byte 8))))
    (unwind-protect
         (let ((tls (boomer:make-tls-client-stream
                     (usocket:socket-stream socket)
                     :hostname "localhost"
                     :verify boomer:+verify-none+)))
           (write-sequence (map '(vector (unsigned-byte 8)) #'char-code
                                (format nil "GET / HTTP/1.0~C~C~C~C"
                                        #\Return #\Linefeed #\Return #\Linefeed))
                           tls)
           (force-output tls)
           ;; Read a byte of the response; post-handshake NewSessionTicket
           ;; messages are processed while waiting for application data.
           (handler-case (read-byte tls nil nil) (error () nil))
           (prog1 (boomer::tls-stream-handshake tls)
             (handler-case (close tls) (error () nil))))
      (ignore-errors (usocket:socket-close socket)))))

(defun run-resumption-scenario (port &rest s-server-args)
  "Connect twice to an openssl s_server started with S-SERVER-ARGS.
   Returns (values second-handshake-ok psk-offered psk-accepted)."
  (boomer::session-ticket-cache-clear "localhost")
  (call-with-openssl-s-server
   port s-server-args
   (lambda ()
     ;; First connection: full handshake, caches the session ticket.
     (resumption-test-connect port)
     (sleep 0.2)
     ;; Second connection: offers the cached ticket as a PSK.
     (let ((hs (resumption-test-connect port)))
       (values t
               (and (boomer::client-handshake-offered-psk hs) t)
               (boomer::client-handshake-psk-accepted hs))))))

(test resumption-against-openssl
  "Session resumption against OpenSSL without HelloRetryRequest.
   Guards against binder transcript regressions (RFC 8446 s4.2.11.2)."
  (if (openssl-tls13-available-p)
      (multiple-value-bind (ok offered accepted)
          (run-resumption-scenario *resumption-test-port*
                                   "-ciphersuites" "TLS_AES_128_GCM_SHA256")
        (is-true ok "Second handshake failed (server rejected our PSK binder)")
        (is-true offered "Client did not offer the cached session ticket")
        (is-true accepted "Server did not accept the PSK (binder mismatch?)"))
      (skip "openssl CLI not available")))

(test resumption-against-openssl-with-hrr
  "Session resumption across a HelloRetryRequest.  The server is limited
   to X25519, and boomer's initial key share is X25519MLKEM768, so the
   server must send HRR.  The binder in the second ClientHello must then
   cover message_hash(ClientHello1) || HelloRetryRequest || Truncate(CH2).
   Any server without ML-KEM support (e.g. Java-based servers such as
   JFrog Artifactory) exercises this path on every resumption attempt."
  (if (openssl-tls13-available-p)
      (multiple-value-bind (ok offered accepted)
          (run-resumption-scenario (+ *resumption-test-port* 1)
                                   "-groups" "X25519")
        (is-true ok "Second handshake failed (server rejected our PSK binder)")
        (is-true offered "Client did not offer the cached session ticket")
        (is-true accepted "Server did not accept the PSK (binder mismatch?)"))
      (skip "openssl CLI not available")))

;;;; Post-handshake messages from OpenSSL through an adopted record layer
;;;
;;; The handshake runs on the blocking stream, then the connection is adopted
;;; and driven by feeding the record layer the octets the socket has ready.
;;; OpenSSL sends its NewSessionTickets after the handshake, a KeyUpdate on a
;;; k or K line written to s_server's standard input, and a KeyUpdate in reply
;;; to one sent with update_requested.

(defun openssl-key-update-peer-version ()
  "The version line of the openssl CLI when it is OpenSSL 1.1.1 or later, whose
   s_server sends a KeyUpdate for a k or K input line, or NIL."
  (handler-case
      (let ((version (uiop:run-program '("openssl" "version")
                                       :output '(:string :stripped t)
                                       :ignore-error-status t)))
        (multiple-value-bind (match groups)
            (cl-ppcre:scan-to-strings "^OpenSSL (\\d+)\\.(\\d+)\\.(\\d+)" version)
          (and match
               (let ((numbers (map 'list #'parse-integer groups)))
                 (loop for have in numbers
                       for need in '(1 1 1)
                       when (> have need) return version
                       when (< have need) return nil
                       finally (return version))))))
    (error () nil)))

(defun live-pump (layer transport received messages until &key (timeout 10))
  "Feed LAYER the octets TRANSPORT has ready until UNTIL, a function of no
   arguments, returns true, or TIMEOUT seconds pass.  Application data LAYER
   serves is appended to RECEIVED, an adjustable octet vector, and each message
   it holds is pushed onto the list in the cons MESSAGES.  Returns the last
   value of UNTIL."
  (let ((deadline (+ (get-internal-real-time)
                     (* timeout internal-time-units-per-second)))
        (buffer (make-array 4096 :element-type '(unsigned-byte 8))))
    (flet ((take-held ()
             (let ((available (boomer:record-layer-plaintext-available layer)))
               (when (plusp available)
                 (let ((octets (make-array available :element-type '(unsigned-byte 8))))
                   (boomer:record-layer-take-plaintext layer octets)
                   (loop for octet across octets do (vector-push-extend octet received)))))
             (when (boomer:record-layer-message-available-p layer)
               (push (multiple-value-list (boomer:record-layer-take-message layer))
                     (car messages)))))
      (loop
        (let ((done (funcall until)))
          (when (or done (> (get-internal-real-time) deadline))
            (return done)))
        (if (listen transport)
            (let ((count 0))
              (loop while (and (< count (length buffer)) (listen transport))
                    do (setf (aref buffer count) (read-byte transport))
                       (incf count))
              (let ((at 0))
                (loop while (< at count)
                      do (incf at (boomer:record-layer-feed-ciphertext
                                   layer buffer :start at :end count))
                         (take-held))))
            (sleep 0.02))))))

(defun live-drain (layer transport)
  "Write everything LAYER owes to TRANSPORT, acknowledging each span in full."
  (loop
    (multiple-value-bind (record start end) (boomer:record-layer-pending-output layer)
      (unless record
        (return))
      (write-sequence record transport :start start :end end)
      (force-output transport)
      (boomer:record-layer-ack-output layer (- end start)))))

(defun live-printed-p (output text &key (timeout 10))
  "True once the file OUTPUT, s_server's standard output, contains TEXT,
   polled for up to TIMEOUT seconds."
  (let ((deadline (+ (get-internal-real-time)
                     (* timeout internal-time-units-per-second))))
    (loop
      (when (search text (or (ignore-errors (uiop:read-file-string output :external-format :latin-1)) ""))
        (return t))
      (when (> (get-internal-real-time) deadline)
        (return nil))
      (sleep 0.05))))

(defun live-key-update-exchange (port)
  "Against an interactive openssl s_server on PORT: complete a handshake on the
   blocking stream, adopt it, and drive the adopted layer through tickets,
   application data both ways, an OpenSSL KeyUpdate with and without
   update_requested, and a boomer KeyUpdate with and without update_requested,
   checking each step with a FiveAM assertion."
  (boomer::session-ticket-cache-clear "localhost")
  (call-with-openssl-s-server
   port '()
   (lambda (process output)
     (let* ((socket (usocket:socket-connect "localhost" port
                                            :element-type '(unsigned-byte 8)))
            (transport (usocket:socket-stream socket))
            (input (uiop:process-info-input process))
            (received (make-array 0 :element-type '(unsigned-byte 8)
                                    :adjustable t :fill-pointer 0))
            (messages (list nil)))
       (unwind-protect
            (let ((layer (boomer:adopt-record-layer-from-tls-stream
                          (boomer:make-tls-client-stream transport
                                                         :hostname "localhost"
                                                         :verify boomer:+verify-none+))))
              (labels ((pump (until)
                         (handler-case (live-pump layer transport received messages until)
                           (error (condition)
                             (fail "Feeding OpenSSL's records signalled ~A: ~A"
                                   (type-of condition) condition)
                             nil)))
                       (heard (text)
                         (lambda () (search text (map 'string #'code-char received))))
                       (say (line)
                         (write-line line input)
                         (finish-output input))
                       (send (text)
                         (boomer:record-layer-submit-plaintext
                          layer boomer:+content-type-application-data+
                          (map '(vector (unsigned-byte 8)) #'char-code
                               (format nil "~A~%" text)))
                         (live-drain layer transport))
                       (read-secret ()
                         (copy-seq (boomer::record-layer-read-traffic-secret layer)))
                       (write-secret ()
                         (copy-seq (boomer::record-layer-write-traffic-secret layer)))
                       (read-advanced (before)
                         (lambda () (not (equalp before (read-secret))))))
                (is (pump (lambda () (plusp (boomer:record-layer-tickets-cached layer))))
                    "OpenSSL's NewSessionTicket reaches the adopted layer and is counted")
                (is (not (null (boomer::session-ticket-cache-get "localhost")))
                    "OpenSSL's NewSessionTicket is in the session ticket cache")
                (send "boomer-1")
                (is (live-printed-p output "boomer-1")
                    "OpenSSL reads application data from the adopted layer")
                (say "openssl-1")
                (is (pump (heard "openssl-1"))
                    "The adopted layer reads application data from OpenSSL")
                (let ((before (read-secret)))
                  (say "k")
                  (is (pump (read-advanced before))
                      "OpenSSL's KeyUpdate with update_not_requested advances the read secret"))
                (is (not (boomer:record-layer-output-pending-p layer))
                    "OpenSSL's update_not_requested stages nothing")
                (say "openssl-2")
                (is (pump (heard "openssl-2"))
                    "Application data from OpenSSL after its KeyUpdate authenticates")
                (send "boomer-2")
                (is (live-printed-p output "boomer-2")
                    "OpenSSL reads application data sent after its KeyUpdate")
                (let ((before-read (read-secret))
                      (before-write (write-secret)))
                  (say "K")
                  (is (pump (read-advanced before-read))
                      "OpenSSL's KeyUpdate with update_requested advances the read secret")
                  (is (boomer:record-layer-output-pending-p layer)
                      "OpenSSL's update_requested leaves a KeyUpdate owed")
                  (live-drain layer transport)
                  (is (not (equalp before-write (write-secret)))
                      "The drained response advances the write secret"))
                (send "boomer-3")
                (is (live-printed-p output "boomer-3")
                    "OpenSSL reads application data under the write keys the response installed")
                (say "openssl-3")
                (is (pump (heard "openssl-3"))
                    "Application data from OpenSSL after the exchange authenticates")
                (let ((before-read (read-secret))
                      (before-write (write-secret)))
                  (boomer:record-layer-request-key-update layer :request-peer-update nil)
                  (live-drain layer transport)
                  (is (not (equalp before-write (write-secret)))
                      "A boomer KeyUpdate with update_not_requested advances the write secret")
                  (send "boomer-4")
                  (is (live-printed-p output "boomer-4")
                      "OpenSSL reads application data after a boomer KeyUpdate")
                  (say "openssl-4")
                  (is (pump (heard "openssl-4"))
                      "OpenSSL's application data after a boomer update_not_requested authenticates")
                  (is (equalp before-read (read-secret))
                      "A boomer update_not_requested leaves the read secret unchanged"))
                (let ((before-read (read-secret)))
                  (boomer:record-layer-request-key-update layer)
                  (live-drain layer transport)
                  (send "boomer-5")
                  (is (live-printed-p output "boomer-5")
                      "OpenSSL reads application data after a boomer update_requested")
                  (say "openssl-5")
                  (is (pump (lambda () (and (funcall (heard "openssl-5"))
                                            (funcall (read-advanced before-read)))))
                      "OpenSSL answers a boomer update_requested with its own KeyUpdate, and its data authenticates"))
                (is (null (car messages))
                    "No alert reached the adopted layer: ~S" (car messages))
                (is (member :established (boomer:record-layer-readiness layer))
                    "The adopted layer is established after every exchange")
                (boomer:record-layer-stage-alert layer boomer:+alert-level-warning+
                                                 boomer:+alert-close-notify+)
                (live-drain layer transport)))
         (ignore-errors (usocket:socket-close socket))
         (boomer::session-ticket-cache-clear "localhost"))))
   :interactive t))

(test fed-layer-services-post-handshake-messages-from-openssl
  "An adopted record layer, fed the octets of a real OpenSSL connection,
   caches OpenSSL's NewSessionTickets and exchanges application data both ways.
   After each KeyUpdate, from either side, with and without update_requested,
   the traffic secrets advance as the RFC requires, application data still
   authenticates in both directions, and no alert arrives.
   Skipped, with the reason stated, when the openssl CLI is not OpenSSL 1.1.1 or
   later, and on Windows: the test drives s_server through a pipe on its
   standard input, and s_server reads standard input on Windows by a different
   route from the select used on POSIX systems."
  (let ((version (openssl-key-update-peer-version)))
    (cond ((uiop:os-windows-p)
           (skip "Windows: s_server reads standard input by a route other than select, so piped k and K lines are not known to be acted on (read from OpenSSL source, not run)"))
          ((null version)
           (skip "openssl CLI absent, or older than OpenSSL 1.1.1"))
          (t
           (format t "~&  KeyUpdate peer: ~A~%" version)
           (live-key-update-exchange (+ *resumption-test-port* 2))))))
