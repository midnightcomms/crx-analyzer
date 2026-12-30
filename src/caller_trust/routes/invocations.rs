//! Source candidates for indirect invocation. Native method identity is not
//! inferred from a spelling; callers retain an explicit replacement boundary.
use super::*;

pub(super) struct Invocation<'t> {
    pub target: Node<'t>,
    pub receiver: Option<Node<'t>>,
    pub offset: usize,
    pub array: Option<Node<'t>>,
    pub indirect: bool,
}
pub(super) fn invocation<'t>(index: &Index<'t, '_>, call: Node<'t>) -> Option<Invocation<'t>> {
    if call.kind() == "new_expression" {
        return Some(Invocation {
            target: expression(field(call, "constructor")?),
            receiver: None,
            offset: 0,
            array: None,
            indirect: false,
        });
    }
    let target = expression(field(call, "function")?);
    let args = field(call, "arguments")?;
    if let Some(owner) = field(target, "object") {
        match property(target, index.source).as_deref() {
            Some("call") => {
                return Some(Invocation {
                    target: owner,
                    receiver: args.named_child(0),
                    offset: 1,
                    array: None,
                    indirect: true,
                })
            }
            Some("apply")
                if text(owner, index.source) == "Reflect" && index.resolve(owner).is_none() =>
            {
                return Some(Invocation {
                    target: args.named_child(0)?,
                    receiver: args.named_child(1),
                    offset: 0,
                    array: args.named_child(2),
                    indirect: true,
                })
            }
            Some("apply") => {
                return Some(Invocation {
                    target: owner,
                    receiver: args.named_child(0),
                    offset: 0,
                    array: args.named_child(1),
                    indirect: true,
                })
            }
            _ => {}
        }
    }
    Some(Invocation {
        target,
        receiver: field(target, "object"),
        offset: 0,
        array: None,
        indirect: false,
    })
}
pub(super) fn supplied<'t>(
    index: &Index<'t, '_>,
    call: Node<'t>,
    position: usize,
) -> Option<(Node<'t>, Path)> {
    let invoke = invocation(index, call)?;
    if let Some(array) = invoke.array {
        // Keep indexing as a projection: holes, spreads, accessors, inherited
        // elements and unknown array-like objects must not become literal proof.
        return Some((array, vec![position.to_string()]));
    }
    if invoke.indirect
        && property(expression(field(call, "function")?), index.source).as_deref() == Some("apply")
    {
        return None;
    }
    let args = field(call, "arguments")?;
    for i in 0..=position + invoke.offset {
        if args.named_child(i)?.kind() == "spread_element" {
            return None;
        }
    }
    Some((args.named_child(position + invoke.offset)?, vec![]))
}
