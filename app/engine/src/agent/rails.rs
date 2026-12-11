//! The agent's rails (F-22 D1, design 5.6, CTO-D02): the per-task
//! budgets, the tools the loop knows, and the typed denials. Every
//! proposed call is re-checked here regardless of what the model or a
//! steering message claims: steering steers, it never widens scope or
//! budgets.

use std::time::{Duration, Instant};

use super::call::ToolCall;

/// The confirmed budget defaults (CEO D3 on #1314: 32 turns, 16 sends,
/// 1 MiB total response bytes, 64 KiB per response, 10 minutes, 3 parse
/// retries). Zero is not unlimited.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budgets {
    pub max_turns: u32,
    pub max_sends: u32,
    pub max_response_bytes_total: u64,
    pub max_response_bytes: usize,
    /// Wall-clock bound on the task's real elapsed time. Paused time
    /// counts against it deliberately (CEO D4 semantics): a parked task
    /// holds no budget-free sends, and the wall check at the next turn
    /// after a resume still bounds it. Fail closed.
    pub wall: Duration,
    pub max_parse_retries: u32,
}

impl Default for Budgets {
    fn default() -> Self {
        Self {
            max_turns: 32,
            max_sends: 16,
            max_response_bytes_total: 1024 * 1024,
            max_response_bytes: 64 * 1024,
            wall: Duration::from_secs(600),
            max_parse_retries: 3,
        }
    }
}

/// What the running task has spent.
#[derive(Clone, Debug)]
pub struct BudgetUse {
    pub turns: u32,
    pub sends: u32,
    pub response_bytes: u64,
    pub parse_retries: u32,
    pub started: Instant,
}

impl BudgetUse {
    pub fn start() -> Self {
        Self {
            turns: 0,
            sends: 0,
            response_bytes: 0,
            parse_retries: 0,
            started: Instant::now(),
        }
    }
}

/// A budget dimension that ran out.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize, thiserror::Error,
)]
#[serde(rename_all = "snake_case")]
pub enum BudgetKind {
    #[error("the turn budget is spent")]
    Turns,
    #[error("the send budget is spent")]
    Sends,
    #[error("the total response-byte budget is spent")]
    ResponseBytes,
    #[error("the wall-clock budget is spent")]
    Wall,
    #[error("the parse-retry budget is spent")]
    ParseRetries,
}

/// The v1 tool vocabulary (design 5.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tool {
    HistoryList,
    ExchangeRead,
    SendOne,
    FindingsWrite,
    /// #1388: a Sniper attack, each request one counted send.
    IntruderAttack,
    /// #1388: the passive checks over one exchange; sends nothing.
    ScannerPassive,
}

impl Tool {
    pub fn name(self) -> &'static str {
        match self {
            Tool::HistoryList => "proxy.history_list",
            Tool::ExchangeRead => "proxy.exchange_read",
            Tool::SendOne => "agent.send_one",
            Tool::FindingsWrite => "findings.write",
            Tool::IntruderAttack => "intruder.attack",
            Tool::ScannerPassive => "scanner.passive",
        }
    }

    /// The tool a call names, or None for anything else.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "proxy.history_list" => Some(Tool::HistoryList),
            "proxy.exchange_read" => Some(Tool::ExchangeRead),
            "agent.send_one" => Some(Tool::SendOne),
            "findings.write" => Some(Tool::FindingsWrite),
            "intruder.attack" => Some(Tool::IntruderAttack),
            "scanner.passive" => Some(Tool::ScannerPassive),
            _ => None,
        }
    }
}

/// Why the rails refused a call. Typed: the loop journals the variant,
/// the model sees the display text, and nothing executes.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Denial {
    /// A tool the vocabulary does not know.
    #[error("unknown tool {0:?}")]
    UnknownTool(String),
    /// `agent.send_one` to a target outside the task scope. The port's
    /// own checkpoint re-runs this at the wire; the rails run it first
    /// so the denial names the task.
    #[error("{scheme}://{host}:{port} is outside the agent task's scope")]
    OutOfScope {
        scheme: &'static str,
        host: String,
        port: u16,
    },
    /// A budget ran out.
    #[error("{0}")]
    Budget(BudgetKind),
}

/// The rails over one parsed call: the tool must be known and the
/// budgets must hold. The scope check for `agent.send_one` runs in
/// `tools::send`, where the call's target is parsed; this gate is what
/// every call passes, every turn.
pub fn check_call(call: &ToolCall, usage: &BudgetUse, budgets: &Budgets) -> Result<Tool, Denial> {
    if usage.turns >= budgets.max_turns {
        return Err(Denial::Budget(BudgetKind::Turns));
    }
    if usage.started.elapsed() >= budgets.wall {
        return Err(Denial::Budget(BudgetKind::Wall));
    }
    if usage.response_bytes >= budgets.max_response_bytes_total {
        return Err(Denial::Budget(BudgetKind::ResponseBytes));
    }
    let tool = Tool::from_name(&call.tool).ok_or_else(|| Denial::UnknownTool(call.tool.clone()))?;
    if matches!(tool, Tool::SendOne | Tool::IntruderAttack) && usage.sends >= budgets.max_sends {
        return Err(Denial::Budget(BudgetKind::Sends));
    }
    Ok(tool)
}

/// Account one parse rejection; the budget answer when it is spent.
pub fn count_parse_retry(usage: &mut BudgetUse, budgets: &Budgets) -> Result<(), Denial> {
    usage.parse_retries += 1;
    if usage.parse_retries > budgets.max_parse_retries {
        return Err(Denial::Budget(BudgetKind::ParseRetries));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(tool: &str) -> ToolCall {
        ToolCall {
            schema: 1,
            tool: tool.into(),
            args: serde_json::Value::Null,
            id: "a".into(),
        }
    }

    #[test]
    fn the_confirmed_defaults_are_the_5_6_values() {
        let b = Budgets::default();
        assert_eq!(b.max_turns, 32);
        assert_eq!(b.max_sends, 16);
        assert_eq!(b.max_response_bytes_total, 1024 * 1024);
        assert_eq!(b.max_response_bytes, 64 * 1024);
        assert_eq!(b.wall, Duration::from_secs(600));
        assert_eq!(b.max_parse_retries, 3);
    }

    #[test]
    fn unknown_tools_and_spent_budgets_are_typed_denials() {
        let budgets = Budgets::default();
        let mut usage = BudgetUse::start();
        assert_eq!(
            check_call(&call("proxy.history_list"), &usage, &budgets),
            Ok(Tool::HistoryList)
        );
        assert!(matches!(
            check_call(&call("intruder.run_everything"), &usage, &budgets),
            Err(Denial::UnknownTool(_))
        ));
        usage.turns = 32;
        assert_eq!(
            check_call(&call("proxy.history_list"), &usage, &budgets),
            Err(Denial::Budget(BudgetKind::Turns))
        );
        usage.turns = 0;
        usage.sends = 16;
        assert_eq!(
            check_call(&call("agent.send_one"), &usage, &budgets),
            Err(Denial::Budget(BudgetKind::Sends))
        );
        assert_eq!(
            check_call(&call("intruder.attack"), &usage, &budgets),
            Err(Denial::Budget(BudgetKind::Sends))
        );
        // A spent send budget does not stop the read-only tools.
        assert_eq!(
            check_call(&call("scanner.passive"), &usage, &budgets),
            Ok(Tool::ScannerPassive)
        );
        assert_eq!(
            check_call(&call("proxy.history_list"), &usage, &budgets),
            Ok(Tool::HistoryList)
        );
        usage.response_bytes = 1024 * 1024;
        assert_eq!(
            check_call(&call("proxy.history_list"), &usage, &budgets),
            Err(Denial::Budget(BudgetKind::ResponseBytes))
        );
    }

    #[test]
    fn parse_retries_run_out() {
        let budgets = Budgets::default();
        let mut usage = BudgetUse::start();
        for _ in 0..3 {
            assert!(count_parse_retry(&mut usage, &budgets).is_ok());
        }
        assert_eq!(
            count_parse_retry(&mut usage, &budgets),
            Err(Denial::Budget(BudgetKind::ParseRetries))
        );
    }
}
