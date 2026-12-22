;; Word list: send every word once and list the answers that differ from the
;; learned baseline.
(module
  (import "webprobe.attack.v1" "word_count" (func $word_count (result i32)))
  (import "webprobe.attack.v1" "queue_word" (func $queue_word (param i32 i32) (result i32)))
  (import "webprobe.attack.v1" "reply_different" (func $different (result i32)))

  (memory (export "memory") 1)

  ;; Called once: queue word 0, 1, 2 ... with no gate (0).
  (func (export "start")
    (local $i i32)
    (block $done
      (loop $next
        (br_if $done (i32.ge_u (local.get $i) (call $word_count)))
        ;; 0 means the run takes no more requests.
        (br_if $done (i32.eqz (call $queue_word (local.get $i) (i32.const 0))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $next))))

  ;; Called for each answer: 1 lists it, 0 leaves it out.
  (func (export "response") (result i32)
    (call $different)))
