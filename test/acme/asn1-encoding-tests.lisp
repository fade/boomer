;;; test/acme/asn1-encoding-tests.lisp --- DER INTEGER encoding for ACME
;;;
;;; SPDX-License-Identifier: MIT
;;;
;;; Checks that the ACME DER encoder emits minimal INTEGERs, and that the
;;; ECDSA signatures it builds are read back by boomer's own DER parser and
;;; ECDSA verifier, which reject a non-minimal INTEGER.

(in-package #:boomer/acme/test)

(def-suite acme-asn1-encoding-tests
  :description "Minimal DER INTEGER encoding of byte vectors and ECDSA signatures.")

(in-suite acme-asn1-encoding-tests)

;;;; ---------------------------------------------------------------------------
;;;; Helpers
;;;; ---------------------------------------------------------------------------

(defun octets (&rest bytes)
  "Return BYTES as an (unsigned-byte 8) vector."
  (make-array (length bytes) :element-type '(unsigned-byte 8)
                             :initial-contents bytes))

(defun integer-content (der)
  "Return the content octets of DER, a short-form INTEGER encoding.
Signals an error when the tag is not INTEGER or the length is not short form."
  (assert (= (aref der 0) #x02) () "Tag ~2,'0X is not INTEGER" (aref der 0))
  (assert (< (aref der 1) #x80) () "Length octet ~2,'0X is not short form"
          (aref der 1))
  (assert (= (length der) (+ 2 (aref der 1))) ()
          "Length octet ~D disagrees with ~D content octets"
          (aref der 1) (- (length der) 2))
  (subseq der 2))

(defun encoded-content (&rest bytes)
  "Encode BYTES with ENCODE-INTEGER-BYTES and return the content octets."
  (integer-content (boomer/acme::encode-integer-bytes (apply #'octets bytes))))

(defun decodes-to (content)
  "Decode CONTENT with boomer's DER INTEGER decoder, or return :REJECTED."
  (handler-case (boomer::decode-der-integer content)
    (error () :rejected)))

(defun fixed-width-value (lead width)
  "Return a WIDTH-octet vector that starts with the octets in LEAD.
The remaining octets are random and nonzero."
  (let ((v (make-array width :element-type '(unsigned-byte 8))))
    (replace v lead)
    (loop for i from (length lead) below width
          do (setf (aref v i) (1+ (random 255))))
    v))

(defun parse-signature-values (der-signature)
  "Read r and s from DER-SIGNATURE through boomer's ECDSA signature parser.
Returns (values r s), or :REJECTED when the parser signals an error."
  (handler-case
      (let ((parsed (boomer::parse-ecdsa-signature der-signature)))
        (values (getf parsed :r) (getf parsed :s)))
    (error () :rejected)))

;;;; ---------------------------------------------------------------------------
;;;; ENCODE-INTEGER-BYTES
;;;; ---------------------------------------------------------------------------

(test leading-zero-before-low-octet-is-dropped
  "A 0x00 lead before an octet below 0x80 is not part of the minimal encoding."
  (let ((content (encoded-content #x00 #x7f #x01 #x02)))
    (is (equalp (octets #x7f #x01 #x02) content))
    (is (eql #x7f0102 (decodes-to content)))))

(test leading-zero-before-high-octet-is-kept-once
  "A 0x00 lead before an octet with its top bit set stays as the sign octet."
  (let ((content (encoded-content #x00 #x80 #x01)))
    (is (equalp (octets #x00 #x80 #x01) content))
    (is (eql #x8001 (decodes-to content)))))

(test redundant-leading-zeros-collapse-to-one-sign-octet
  "Two 0x00 leads before a high octet collapse to the single sign octet."
  (let ((content (encoded-content #x00 #x00 #x80 #x01)))
    (is (equalp (octets #x00 #x80 #x01) content))
    (is (eql #x8001 (decodes-to content)))))

(test all-zero-input-encodes-as-single-zero-octet
  "An all-zero magnitude encodes as one 0x00 octet."
  (let ((content (encoded-content #x00 #x00 #x00)))
    (is (equalp (octets #x00) content))
    (is (eql 0 (decodes-to content)))))

(test empty-input-encodes-as-single-zero-octet
  "An empty magnitude is zero, and a DER INTEGER needs at least one octet."
  (let ((content (encoded-content)))
    (is (equalp (octets #x00) content))
    (is (eql 0 (decodes-to content)))))

(test high-octet-without-lead-gains-sign-octet
  "A first octet with its top bit set gains a 0x00 sign octet."
  (let ((content (encoded-content #x80 #x01)))
    (is (equalp (octets #x00 #x80 #x01) content))
    (is (eql #x8001 (decodes-to content)))))

;;;; ---------------------------------------------------------------------------
;;;; ENCODE-ECDSA-SIGNATURE
;;;; ---------------------------------------------------------------------------

(test ecdsa-signature-with-zero-led-halves-reads-back
  "Fixed-width r and s led by 0x00 read back exactly through the verifier's parser.
r is led by 0x00 0x7f, which must lose the zero; s is led by 0x00 0x80, which
must keep it."
  (let* ((r-bytes (fixed-width-value (octets #x00 #x7f) 32))
         (s-bytes (fixed-width-value (octets #x00 #x80) 32))
         (der (boomer/acme::encode-ecdsa-signature
               (concatenate '(vector (unsigned-byte 8)) r-bytes s-bytes))))
    (multiple-value-bind (r s) (parse-signature-values der)
      (is (eql (ironclad:octets-to-integer r-bytes) r))
      (is (eql (ironclad:octets-to-integer s-bytes) s)))))

(defparameter *sampled-signature-count* 3000
  "Number of real P-256 signatures the round-trip sample signs and verifies.")

(test sampled-ecdsa-signatures-verify-through-boomer
  "Real P-256 signatures, DER encoded by the ACME encoder, verify through boomer.
The sample must include signatures whose r or s has a removable 0x00 lead;
about one signature in 256 does."
  (multiple-value-bind (private-key public-key)
      (ironclad:generate-key-pair :secp256r1)
    (let ((public-point (getf (ironclad:destructure-public-key public-key) :y))
          (zero-led 0)
          (failures 0))
      (dotimes (i *sampled-signature-count*)
        (let* ((message (ironclad:random-data 48))
               (raw (ironclad:sign-message
                     private-key (ironclad:digest-sequence :sha256 message)))
               (half (/ (length raw) 2)))
          (when (or (and (zerop (aref raw 0)) (< (aref raw 1) #x80))
                    (and (zerop (aref raw half)) (< (aref raw (1+ half)) #x80)))
            (incf zero-led))
          (handler-case
              (boomer::verify-ecdsa-signature
               public-point message
               (boomer/acme::encode-ecdsa-signature raw)
               :sha256 :secp256r1)
            (error () (incf failures)))))
      (is (plusp zero-led)
          "The sample held no signature with a removable 0x00 lead")
      (is (zerop failures)
          "~D of ~D signatures failed verification (~D had a removable 0x00 lead)"
          failures *sampled-signature-count* zero-led))))

(defun run-acme-asn1-encoding-tests ()
  "Run the ACME DER INTEGER encoding suite. Returns T if all tests pass."
  (run! 'acme-asn1-encoding-tests))
