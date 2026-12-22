;; Race: hold 20 copies of one request at a gate, then release them together.
;; The copies carry the first word of the list, or nothing when the list is
;; empty. A server that lets a thing happen once should answer one of them
;; differently from the other nineteen.
(module
  (import "webprobe.attack.v1" "word_count" (func $word_count (result i32)))
  (import "webprobe.attack.v1" "queue_word" (func $queue_word (param i32 i32) (result i32)))
  (import "webprobe.attack.v1" "queue" (func $queue (param i32 i32 i32) (result i32)))
  (import "webprobe.attack.v1" "release" (func $release (param i32)))

  (memory (export "memory") 1)

  ;; One more request at gate 1; 0 when it can hold no more.
  (func $hold_one (result i32)
    (if (result i32) (call $word_count)
      (then (call $queue_word (i32.const 0) (i32.const 1)))
      (else (call $queue (i32.const 0) (i32.const 0) (i32.const 1)))))

  (func (export "start")
    (local $held i32)
    (block $full
      (loop $next
        (br_if $full (i32.ge_u (local.get $held) (i32.const 20)))
        (br_if $full (i32.eqz (call $hold_one)))
        (local.set $held (i32.add (local.get $held) (i32.const 1)))
        (br $next)))
    (call $release (i32.const 1)))

  ;; List every answer.
  (func (export "response") (result i32)
    (i32.const 1)))
