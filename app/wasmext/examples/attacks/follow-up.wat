;; Follow-up: send every word, and when a word is answered with status 200, ask
;; for the same name with ".bak" after it. Only answers with status 200 are
;; listed.
(module
  (import "webprobe.attack.v1" "word_count" (func $word_count (result i32)))
  (import "webprobe.attack.v1" "queue_word" (func $queue_word (param i32 i32) (result i32)))
  (import "webprobe.attack.v1" "queue" (func $queue (param i32 i32 i32) (result i32)))
  (import "webprobe.attack.v1" "reply_status" (func $status (result i32)))
  (import "webprobe.attack.v1" "payload_read" (func $payload_read (param i32 i32) (result i32)))

  (memory (export "memory") 1)
  (data (i32.const 0) ".bak")

  (func (export "start")
    (local $i i32)
    (block $done
      (loop $next
        (br_if $done (i32.ge_u (local.get $i) (call $word_count)))
        (br_if $done (i32.eqz (call $queue_word (local.get $i) (i32.const 0))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $next))))

  ;; Whether the $len bytes at 1024 end with ".bak": that request was already
  ;; a follow-up.
  (func $is_follow_up (param $len i32) (result i32)
    (if (result i32) (i32.lt_u (local.get $len) (i32.const 4))
      (then (i32.const 0))
      (else
        (i32.eq
          (i32.load align=1 (i32.add (i32.const 1020) (local.get $len)))
          (i32.load align=1 (i32.const 0))))))

  (func (export "response") (result i32)
    (local $len i32)
    (if (i32.ne (call $status) (i32.const 200))
      (then (return (i32.const 0))))
    ;; The payload goes to address 1024, 4096 bytes of it at most.
    (local.set $len (call $payload_read (i32.const 1024) (i32.const 4096)))
    (if (i32.eqz (call $is_follow_up (local.get $len)))
      (then
        (i32.store align=1
          (i32.add (i32.const 1024) (local.get $len))
          (i32.load align=1 (i32.const 0)))
        (drop
          (call $queue
            (i32.const 1024)
            (i32.add (local.get $len) (i32.const 4))
            (i32.const 0)))))
    (i32.const 1)))
