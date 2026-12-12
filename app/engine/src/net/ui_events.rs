//! AR-07 (F11): one typed queue from the engine to the desktop UI.
//!
//! Before, each feature had its own channel on `Shared` (`tool_log` for the
//! Logger, `tool_sends` for what extensions send to Intruder, Comparer and
//! Decoder). They are one queue of [`EngineEvent`] values now: producers
//! push, and each UI consumer takes the kind it handles once per frame
//! (the egui pattern: worker, queue, take in `ui()`, `request_repaint`).

use super::*;
use std::collections::VecDeque;

/// Something the engine has for the UI.
#[derive(Clone, Debug, PartialEq)]
pub enum EngineEvent {
    /// A request a tool sent (Repeater, Intruder, Scanner, ...), for the
    /// Logger. Proxy traffic reaches the Logger through the history instead.
    ToolExchange(ToolExchange),
    /// An extension sent an item to Intruder, Comparer or Decoder, whose
    /// state is the desktop app's.
    ToolSend(webprobe_support::ext::ToolSend),
}

/// The queue. Tool exchanges are capped at [`TOOL_LOG_MAX`], dropping the
/// oldest; extension sends are user actions and are never dropped.
#[derive(Default)]
pub struct UiEvents {
    queue: Mutex<Queue>,
}

#[derive(Default)]
struct Queue {
    events: VecDeque<EngineEvent>,
    /// How many of `events` are tool exchanges (for the cap).
    exchanges: usize,
}

impl UiEvents {
    pub fn push(&self, event: EngineEvent) {
        let mut q = self.queue.lock();
        if matches!(event, EngineEvent::ToolExchange(_)) {
            if q.exchanges >= TOOL_LOG_MAX
                && let Some(oldest) = q
                    .events
                    .iter()
                    .position(|e| matches!(e, EngineEvent::ToolExchange(_)))
            {
                q.events.remove(oldest);
                q.exchanges -= 1;
            }
            q.exchanges += 1;
        }
        q.events.push_back(event);
    }

    /// Take the waiting tool exchanges, oldest first, leaving other events.
    pub fn take_tool_exchanges(&self) -> Vec<ToolExchange> {
        self.take(|e| matches!(e, EngineEvent::ToolExchange(_)))
            .into_iter()
            .filter_map(|e| match e {
                EngineEvent::ToolExchange(x) => Some(x),
                _ => None,
            })
            .collect()
    }

    /// Take the waiting extension sends, oldest first, leaving other events.
    pub fn take_tool_sends(&self) -> Vec<webprobe_support::ext::ToolSend> {
        self.take(|e| matches!(e, EngineEvent::ToolSend(_)))
            .into_iter()
            .filter_map(|e| match e {
                EngineEvent::ToolSend(s) => Some(s),
                _ => None,
            })
            .collect()
    }

    /// The waiting tool exchanges, without taking them.
    pub fn tool_exchanges(&self) -> Vec<ToolExchange> {
        self.queue
            .lock()
            .events
            .iter()
            .filter_map(|e| match e {
                EngineEvent::ToolExchange(x) => Some(x.clone()),
                _ => None,
            })
            .collect()
    }

    /// The waiting extension sends, without taking them.
    pub fn tool_sends(&self) -> Vec<webprobe_support::ext::ToolSend> {
        self.queue
            .lock()
            .events
            .iter()
            .filter_map(|e| match e {
                EngineEvent::ToolSend(s) => Some(s.clone()),
                _ => None,
            })
            .collect()
    }

    /// Take the events `wanted` picks, oldest first; the rest stay queued.
    fn take(&self, wanted: impl Fn(&EngineEvent) -> bool) -> Vec<EngineEvent> {
        let mut q = self.queue.lock();
        let (taken, kept): (Vec<_>, Vec<_>) = q.events.drain(..).partition(|e| wanted(e));
        let kept = VecDeque::from(kept);
        q.exchanges = kept
            .iter()
            .filter(|e| matches!(e, EngineEvent::ToolExchange(_)))
            .count();
        q.events = kept;
        taken
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use webprobe_support::ext::ToolSend;

    fn exchange(path: &str) -> ToolExchange {
        ToolExchange {
            timing: None,
            ts: 0,
            tool: "Repeater",
            host: "a.test".into(),
            port: 80,
            https: false,
            method: "GET".into(),
            path: path.into(),
            status: "200".into(),
            req_len: 0,
            resp_len: 0,
            mime: String::new(),
            request: Arc::from(&b""[..]),
            response: None,
            task: 0,
        }
    }

    #[test]
    fn each_consumer_takes_its_own_kind_in_order() {
        let q = UiEvents::default();
        q.push(EngineEvent::ToolExchange(exchange("/1")));
        q.push(EngineEvent::ToolSend(ToolSend::Comparer(b"a".to_vec())));
        q.push(EngineEvent::ToolExchange(exchange("/2")));
        q.push(EngineEvent::ToolSend(ToolSend::Decoder(b"b".to_vec())));
        let paths: Vec<_> = q
            .take_tool_exchanges()
            .into_iter()
            .map(|x| x.path)
            .collect();
        assert_eq!(paths, ["/1", "/2"]);
        assert!(q.tool_exchanges().is_empty());
        assert_eq!(
            q.take_tool_sends(),
            [
                ToolSend::Comparer(b"a".to_vec()),
                ToolSend::Decoder(b"b".to_vec())
            ]
        );
        assert!(q.tool_sends().is_empty());
    }

    #[test]
    fn exchanges_drop_the_oldest_past_the_cap_but_sends_stay() {
        let q = UiEvents::default();
        q.push(EngineEvent::ToolSend(ToolSend::Comparer(b"kept".to_vec())));
        for i in 0..TOOL_LOG_MAX + 3 {
            q.push(EngineEvent::ToolExchange(exchange(&format!("/{i}"))));
        }
        let log = q.tool_exchanges();
        assert_eq!(log.len(), TOOL_LOG_MAX);
        assert_eq!(log[0].path, "/3");
        assert_eq!(q.tool_sends(), [ToolSend::Comparer(b"kept".to_vec())]);
    }
}
