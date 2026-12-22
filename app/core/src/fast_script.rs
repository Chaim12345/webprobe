//! Scripted attacks (ledger NX-19): the WebAssembly sandbox behind the
//! engine's [`Script`]. The engine cannot reach the sandbox crate and the
//! sandbox knows nothing of the engine, so the two meet here.

use webprobe_engine::fast_send::script::{self, Actions, Example, Order, Reply, Script};
use webprobe_wasmext::attack::{self, AttackError, AttackScript};

use crate::fast_send::ScriptError;

const EXAMPLES: [Example; attack::EXAMPLES.len()] = {
    const fn example(at: usize) -> Example {
        let (key, label, source) = attack::EXAMPLES[at];
        Example { key, label, source }
    }
    [example(0), example(1), example(2)]
};

/// Give the engine the sandbox and the examples.
pub fn register() {
    script::register(script::Runtime {
        load,
        examples: &EXAMPLES,
    });
}

fn load(source: &[u8], words: Vec<String>) -> Result<Box<dyn Script>, ScriptError> {
    let script = AttackScript::load(source, words).map_err(|e| ScriptError::Load(e.to_string()))?;
    Ok(Box::new(Sandboxed(script)))
}

struct Sandboxed(AttackScript);

impl Script for Sandboxed {
    fn start(&mut self, room: usize) -> Result<Actions, ScriptError> {
        self.0.start(room).map(actions).map_err(trap)
    }

    fn response(&mut self, reply: &Reply, room: usize) -> Result<Actions, ScriptError> {
        let reply = attack::Reply {
            number: reply.number,
            payload: reply.payload.clone(),
            status: reply.status,
            length: reply.length,
            ms: reply.ms,
            different: reply.different,
            gate: reply.gate,
            response: reply.response.clone(),
        };
        self.0.response(reply, room).map(actions).map_err(trap)
    }
}

fn trap(error: AttackError) -> ScriptError {
    ScriptError::Trap(error.to_string())
}

fn actions(asked: attack::Actions) -> Actions {
    Actions {
        orders: asked
            .orders
            .into_iter()
            .map(|order| match order {
                attack::Order::Payload { payload, gate } => Order::Payload { payload, gate },
                attack::Order::Request { raw, gate } => Order::Request { raw, gate },
                attack::Order::Release { gate } => Order::Release { gate },
            })
            .collect(),
        keep: asked.keep,
        stop: asked.stop,
        log: asked.log,
    }
}

#[cfg(test)]
mod tests;
