#lang racket
; HTTP request helper built on curl.
;
; Racket's own HTTP clients (net/http-client, net/url) transmit requests with
; LF-only line endings, which Reddit's WAF rejects with a 403 "network policy"
; block.  curl speaks the protocol correctly (CRLF line endings, TLS, HTTP/2)
; and honours HTTP(S)_PROXY, so this module shells out to curl for every
; request.
;
; The response body and headers are dumped to temporary files (curl -o / -D);
; the final status code is requested on stdout (-w '%{http_code}')

(provide http-request
         http-request-once
         header-ref
         header-value
         ensure-success-status-code
         exn:fail:network:http)

(require racket/system
         racket/file
         racket/list
         racket/port
         racket/string)

(require "./threading.rkt")

;; ---------------------------------------------------------------- exception

(struct exn:fail:network:http exn:fail:network (status-code reason-phrase)
  #:extra-constructor-name make-exn:fail:network:http
  #:transparent)

;; Raise exn:fail:network:http unless status-code is a 2xx code.
(define (ensure-success-status-code status-code)
  (when (or (not (number? status-code))
             (< status-code 200)
             (> status-code 299))
    (raise (make-exn:fail:network:http
            (format "HTTP status code does not indicate success: ~a" status-code)
            (current-continuation-marks)
            (if (number? status-code) status-code 0)
            ""))))

;; ---------------------------------------------------------- header helpers
;;
;; `headers` is a list of response header lines of the form "Name: value"
;; (status lines and blank lines have been dropped).

;; Look up a response header value by (case-insensitive) name.
(define (header-ref headers header-name)
  (define result (header-value headers header-name))
  (unless result
    (raise-arguments-error 'header-ref
                           "no value found for header"
                           "name" header-name))
  result)

;; Like header-ref, but returns #f instead of raising when the header is absent.
(define (header-value headers header-name)
  (let* ([prefix (string-append header-name ":")]
         [n (string-length prefix)]
         [line (findf (lambda (l)
                        (and (>= (string-length l) n)
                             (string-ci=? (substring l 0 n)
                                          (string-downcase prefix))))
                      headers)])
    (and line (string-trim (substring line n)))))

;; True when `line` looks like an HTTP header line "Name: value" (as opposed to
;; a status line "HTTP/..." or a blank line).
(define (header-line? line)
  (and (not (string=? line ""))
       (regexp-match #rx"^[A-Za-z0-9-]+:" line)))

;; Read the response header lines dumped by `curl -D`.
(define (read-response-header-lines path)
  (if (not (file-exists? path))
      '()
      (let ([content (call-with-input-file path #:mode 'text port->string)])
        (filter header-line? (string-split content "\r\n")))))

;; ---------------------------------------------------------- curl discovery

;; Find an absolute path to a `curl` executable.  Both the local machine and
;; GitHub Actions place curl in /usr/bin, but we fall back to a PATH search and
;; finally to the bare name (resolvable by Racket on full installs).
(define (curl-path)
  (define path-var (getenv "PATH"))
  (define path-candidates
    (if path-var
        (map (lambda (d) (string-append d "/curl")) (string-split path-var ":"))
        '()))
  (define candidates
    (append '("/usr/bin/curl" "/usr/local/bin/curl" "/bin/curl")
            path-candidates))
  (define found (filter file-exists? candidates))
  (if (null? found)
      "curl"
      (car found)))

;; ---------------------------------------------------------- one request

;; Run a single HTTP request by shelling out to `curl`.
;;
;; Returns (values status-code headers body-bytes) where:
;;   status-code : exact-nonnegative-integer? - the final response status code
;;   headers     : (listof string?)           - response header lines
;;   body-bytes  : bytes?                     - the response body
(define (http-request-once url
                           #:method [method 'get]
                           #:headers [headers '()]
                           #:data [data #f]
                           #:max-time [max-time 30])
  (define tmp-dir (make-temporary-directory))
  (define data-file (build-path tmp-dir "data"))
  (define body-file (build-path tmp-dir "body"))
  (define headers-file (build-path tmp-dir "headers"))
  (define (cleanup)
    (when (directory-exists? tmp-dir)
      (delete-directory/files tmp-dir)))
  (with-handlers ([exn:fail? (lambda (e) (cleanup) (raise e))])
    (when data
      (call-with-output-file data-file
        #:exists 'truncate/replace
        #:mode 'binary
        (lambda (op)
          (write-bytes (if (bytes? data) data (string->bytes/utf-8 data)) op))))
    (define curl-args
      (append
       (list (curl-path)
             "-sS"
             "--max-time" (number->string max-time)
             "-D" (path->string headers-file)
             "-o" (path->string body-file)
             "-w" "%{http_code}"
             "-X" (string-upcase (symbol->string method)))
       (append* (map (lambda (h) (list "-H" h)) headers))
       (if data
           (list "--data-binary" (string-append "@" (path->string data-file)))
           '())
       (list url)))
    (define out-buf (open-output-bytes))
    (define err-buf (open-output-bytes))
    (define result (apply process*/ports out-buf #f err-buf curl-args))
    (define control (list-ref result 4))
    (control 'wait)
    (define exit-code (control 'exit-code))
    (define out-bytes (get-output-bytes out-buf))
    (define err-bytes (get-output-bytes err-buf))
    (define body-bytes
      (if (file-exists? body-file)
          (call-with-input-file body-file #:mode 'binary port->bytes)
          (bytes)))
    (define header-lines (read-response-header-lines headers-file))
    (cleanup)
    (unless (and (integer? exit-code) (zero? exit-code))
      (raise (exn:fail
              (format "curl exited with status ~a while requesting ~a: ~a"
                      exit-code url (bytes->string/utf-8 err-bytes))
              (current-continuation-marks))))
    (define status-code
      (string->number (string-trim (bytes->string/utf-8 out-bytes))))
    (values status-code header-lines body-bytes)))

;; ------------------------------------------------------------ retry wrapper

;; Convenience wrapper around http-request-once with retry logic.
;; Retries on 429 (rate limited) and 5xx (server error) responses, sleeping
;; based on the x-ratelimit-reset / Retry-After response header when present.
(define (http-request url
                      #:method [method 'get]
                      #:headers [headers '()]
                      #:data [data #f]
                      #:max-time [max-time 30]
                      #:max-retry-attempts [max-retry-attempts 3])
  (let retry ([attempts-left max-retry-attempts])
    (let-values ([(status-code headers body-bytes)
                   (http-request-once url
                                       #:method method
                                       #:headers headers
                                       #:data data
                                       #:max-time max-time)])
      (define ok?
        (and (number? status-code)
             (<= 200 status-code)
             (< status-code 500)
             (not (= status-code 429))
             (not (= status-code 403))))
      (if ok?
          (values status-code headers body-bytes)
          (if (zero? attempts-left)
              (raise (make-exn:fail:network:http
                     (format "HTTP status code does not indicate success: ~a (after ~a retries)"
                             status-code max-retry-attempts)
                     (current-continuation-marks)
                     (if (number? status-code) status-code 0)
                     ""))
              (let* ([reset (string->number (or (header-value headers "x-ratelimit-reset") ""))]
                     [after (string->number (or (header-value headers "retry-after") ""))]
                     [floor (if (= status-code 403) 10 5)]
                     [wait  (cond
                              [reset (+ reset 1)]
                              [after (+ after 1)]
                              [else  floor])]
                     [sleep-seconds (max floor wait)])
                (printf "HTTP ~a; retrying in ~a second(s) (~a more attempt(s))...~n"
                        status-code sleep-seconds attempts-left)
                (when (or (= status-code 403) (= status-code 429))
                  (printf "response body: ~a~n"
                          (bytes->string/utf-8 body-bytes)))
                (sleep sleep-seconds)
                (retry (- attempts-left 1))))))))
