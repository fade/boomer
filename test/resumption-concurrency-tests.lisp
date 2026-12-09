;;; resumption-concurrency-tests.lisp --- Resumption globals under concurrent handshakes
;;;
;;; SPDX-License-Identifier: MIT
;;;
;;; Copyright (C) 2026 Brian O'Reilly <fade@deepsky.com>
;;;
;;; *SESSION-TICKET-CACHE* and *SERVER-TICKET-KEY* are process-global, and
;;; handshakes on worker threads touch both.  Each race test runs an unlocked
;;; control arm and the shipped locked functions off the same spin barrier.
;;; The control arm uses the internal unlocked variants, which exist for these
;;; tests alone.  A clean control arm means the harness cannot see the race,
;;; and then a clean locked arm is not evidence either.

(in-package #:boomer/test)

(in-suite security-regression-tests)

(defparameter *ticket-race-threads* 8
  "Threads released together from the spin barrier in each race trial.")

(defparameter *ticket-race-deadline-seconds* 10
  "Seconds a race trial waits for its threads before destroying the rest.")

(defun %run-off-spin-barrier (thread-count function)
  "Call FUNCTION with each index below THREAD-COUNT, one thread per index.
   Every thread spins until all of them have started, so the calls overlap.
   Return a list with one entry per thread, in index order:
     (:VALUE value) for a normal return;
     (:ERROR text) for an ERROR signalled;
     :HUNG for a thread still running at the deadline, which is destroyed."
  (let* ((ready 0)
         (ready-lock (bt:make-lock "spin-barrier-ready"))
         (release (list nil))
         (results (make-array thread-count :initial-element :hung))
         (threads
           (loop for index below thread-count
                 collect (let ((index index))
                           (bt:make-thread
                            (lambda ()
                              (bt:with-lock-held (ready-lock) (incf ready))
                              (loop until (car release))
                              (setf (aref results index)
                                    (handler-case (list :value (funcall function index))
                                      (error (e) (list :error (princ-to-string e))))))
                            :name "ticket-race")))))
    (loop until (bt:with-lock-held (ready-lock) (= ready thread-count)))
    (setf (car release) t)
    (let ((deadline (+ (get-internal-real-time)
                       (* *ticket-race-deadline-seconds* internal-time-units-per-second))))
      (loop while (and (some #'bt:thread-alive-p threads)
                       (< (get-internal-real-time) deadline))
            do (sleep 0.001))
      (dolist (thread threads)
        (when (bt:thread-alive-p thread)
          (ignore-errors (bt:destroy-thread thread)))))
    (coerce results 'list)))

(defun %barrier-entry-value-p (entry)
  "True when ENTRY from %RUN-OFF-SPIN-BARRIER records a normal return."
  (and (consp entry) (eq (first entry) :value)))

(defun %server-ticket-key-trial (ensure)
  "Clear *SERVER-TICKET-KEY*, call ENSURE on every barrier thread, then restore it.
   Return T when the trial is faulty.  A trial is faulty when a thread fails to
   return, or when a returned key differs from the key stored at the end."
  (let ((saved boomer:*server-ticket-key*))
    (unwind-protect
         (progn
           (setf boomer:*server-ticket-key* nil)
           (let* ((entries (%run-off-spin-barrier
                            *ticket-race-threads*
                            (lambda (index)
                              (declare (ignore index))
                              (funcall ensure))))
                  (stored boomer:*server-ticket-key*))
             (not (and (every #'%barrier-entry-value-p entries)
                       (every (lambda (entry) (equalp (second entry) stored)) entries)))))
      (setf boomer:*server-ticket-key* saved))))

(defun %ticket-cache-race-host (prefix thread index)
  "Return the host name for entry INDEX of THREAD in a cache race trial."
  (format nil "~A-~D-~D.race.test" prefix thread index))

(defun %ticket-cache-table-intact-p (table threads per-thread)
  "True when TABLE holds exactly the fresh entries of a cache race trial.
   A table too damaged to read counts as not intact."
  (handler-case
      (and (= (* threads per-thread) (hash-table-count table))
           (loop for thread below threads
                 always (loop for index below per-thread
                              always (and (gethash (%ticket-cache-race-host "fresh" thread index)
                                                   table)
                                          (not (gethash (%ticket-cache-race-host
                                                         "stale" thread index)
                                                        table))))))
    (error () nil)))

(defun %session-ticket-cache-trial (get put per-thread)
  "Drive GET and PUT from every barrier thread against one fresh cache table.
   Each thread stores PER-THREAD unexpired tickets under its own names.  It also
   looks up PER-THREAD expired tickets seeded beforehand, and each lookup
   removes its entry.  Return T when the trial is faulty.  A trial is faulty
   when a thread fails to return, when a lookup returns a ticket, or when the
   final table is not intact."
  (let ((table (make-hash-table :test 'equal))
        (threads *ticket-race-threads*))
    (let ((boomer:*session-ticket-cache* table))
      (dotimes (thread threads)
        (dotimes (index per-thread)
          (funcall put (%ticket-cache-race-host "stale" thread index)
                   (boomer::make-session-ticket :lifetime 0)))))
    (let ((entries (%run-off-spin-barrier
                    threads
                    (lambda (thread)
                      (let ((boomer:*session-ticket-cache* table))
                        (loop for index below per-thread
                              do (funcall put (%ticket-cache-race-host "fresh" thread index)
                                          (boomer::make-session-ticket :lifetime 3600))
                              count (funcall get (%ticket-cache-race-host
                                                  "stale" thread index))))))))
      (not (and (every #'%barrier-entry-value-p entries)
                (every (lambda (entry) (eql 0 (second entry))) entries)
                (%ticket-cache-table-intact-p table threads per-thread))))))

(test resumption-global-locks-exist-at-load
  "Both resumption globals hold a real lock from load time, so no caller path
   meets a missing lock."
  (is (bt:lock-p boomer::*session-ticket-cache-lock*)
      "*SESSION-TICKET-CACHE-LOCK* is ~S, not a lock."
      boomer::*session-ticket-cache-lock*)
  (is (bt:lock-p boomer::*server-ticket-key-lock*)
      "*SERVER-TICKET-KEY-LOCK* is ~S, not a lock."
      boomer::*server-ticket-key-lock*))

(test server-ticket-key-initializes-once-across-threads
  "Threads that call ENSURE-SERVER-TICKET-KEY together on an unset key all get
   the one key that is stored.  A second key leaves every ticket sealed under
   the other one undecryptable."
  (let ((trials 20)
        (unlocked-faults 0)
        (locked-faults 0))
    (dotimes (trial trials)
      (when (%server-ticket-key-trial #'boomer::%ensure-server-ticket-key-unlocked)
        (incf unlocked-faults))
      (when (%server-ticket-key-trial #'boomer::ensure-server-ticket-key)
        (incf locked-faults)))
    (is (plusp unlocked-faults)
        "Unlocked key control returned one stored key in all ~D trials; the race is not observed, so the locked result is not evidence."
        trials)
    (is (zerop locked-faults)
        "ENSURE-SERVER-TICKET-KEY returned a key other than the stored one in ~D of ~D trials."
        locked-faults trials)))

(test session-ticket-cache-loses-nothing-across-threads
  "Threads that store tickets and expire others in one shared cache leave every
   stored ticket in place and every expired one gone.  The expiry runs inside
   SESSION-TICKET-CACHE-GET, so the lookup path is a mutation site too."
  (let ((trials 5)
        (per-thread 400)
        (unlocked-faults 0)
        (locked-faults 0))
    (dotimes (trial trials)
      (when (%session-ticket-cache-trial #'boomer::%session-ticket-cache-get-unlocked
                                         #'boomer::%session-ticket-cache-put-unlocked
                                         per-thread)
        (incf unlocked-faults))
      (when (%session-ticket-cache-trial #'boomer::session-ticket-cache-get
                                         #'boomer::session-ticket-cache-put
                                         per-thread)
        (incf locked-faults)))
    (is (plusp unlocked-faults)
        "Unlocked cache control kept every entry in all ~D trials; the race is not observed, so the locked result is not evidence."
        trials)
    (is (zerop locked-faults)
        "The session ticket cache lost or corrupted entries in ~D of ~D trials."
        locked-faults trials)))

(defparameter *unlocked-ticket-variants*
  '("%SESSION-TICKET-CACHE-GET-UNLOCKED"
    "%SESSION-TICKET-CACHE-PUT-UNLOCKED"
    "%ENSURE-SERVER-TICKET-KEY-UNLOCKED")
  "Internal functions that touch the resumption globals without their locks.")

(defun %shipped-source-files ()
  "Return the pathnames of boomer.asd and of every source file in the systems
   it defines for use outside the test suites."
  (labels ((walk (component)
             (cond ((typep component 'asdf:parent-component)
                    (mapcan #'walk (copy-list (asdf:component-children component))))
                   ((typep component 'asdf:cl-source-file)
                    (list (asdf:component-pathname component))))))
    (cons (asdf:system-source-file (asdf:find-system "boomer"))
          (loop for name in '("boomer" "boomer/cl+ssl-compat" "boomer/acme"
                              "boomer/acme+hunchentoot")
                append (walk (asdf:find-system name))))))

(defun %count-name-occurrences (name pathname)
  "Return how many times NAME occurs in the text of PATHNAME, ignoring case."
  (let ((text (string-upcase (uiop:read-file-string pathname))))
    (loop for start = 0 then (+ found (length name))
          for found = (search name text :start2 start)
          while found
          count t)))

(test unlocked-ticket-variants-stay-out-of-shipped-code
  "The unlocked variants are withheld from the BOOMER exports.  In shipped
   source each name occurs once, in its own definition in resumption.lisp, so
   no shipped caller reaches them.  The scan reads text, so it also counts
   comments and docstrings.  It cannot see a name built at run time."
  (let ((files (%shipped-source-files))
        (resumption (asdf:component-pathname
                     (asdf:find-component (asdf:find-system "boomer")
                                          '("src/handshake" "resumption")))))
    (is (member resumption files :test #'equal)
        "The shipped source scan does not include ~A." resumption)
    (dolist (name *unlocked-ticket-variants*)
      (multiple-value-bind (symbol status) (find-symbol name :boomer)
        (is (and symbol (fboundp symbol))
            "~A is not defined in BOOMER." name)
        (is (not (eq status :external))
            "~A is exported from BOOMER." name))
      (let ((sites (loop for file in files
                         for count = (%count-name-occurrences name file)
                         when (plusp count)
                           collect (cons (enough-namestring file) count))))
        (is (equal sites (list (cons (enough-namestring resumption) 1)))
            "~A occurs in shipped source at ~S; expected its definition only."
            name sites)))))
