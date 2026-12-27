use super::{mux::Mux, *};
use crate::wire::Packet;
use tokio::time::{Duration, Instant, MissedTickBehavior, interval};

pub(super) async fn run<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut transport: Transport<S>,
    mut actions: mpsc::Receiver<Action>,
    snap: watch::Sender<Snapshot>,
    mut mux: Mux,
    _connection: Option<OwnedSemaphorePermit>,
) -> Result<()> {
    let wake = mux.wake.clone();
    let mut tick = interval(Duration::from_millis(50));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut business = Instant::now();
    let mut inbound = business;
    let mut last_ping = business;
    let mut missed = 0usize;
    let mut last_size = 0;
    loop {
        // Bound one write turn so inbound control messages and cancellations
        // continue to progress even with a permanently writable stream.
        let mut batch = 0;
        let mut total = 0usize;
        let mut receipts = [(None, 0usize); 8];
        let now = Instant::now();
        let until = now + mux.limits.request;
        while batch < receipts.len() && total < 64 * 1024 {
            let Some((packet, id)) = mux.next(Instant::now().into_std())? else {
                break;
            };
            tokio::time::timeout_at(until, transport.enqueue(&packet))
                .await
                .map_err(|_| Error::Timeout("transport write"))??;
            if id.is_some() {
                business = Instant::now()
            }
            receipts[batch] = (id, packet.len());
            total += packet.len();
            batch += 1;
        }
        let busy = batch == receipts.len() || total >= 64 * 1024;
        if batch != 0 {
            tokio::time::timeout_at(until, transport.flush_batch())
                .await
                .map_err(|_| Error::Timeout("transport flush"))??;
            for &(id, len) in &receipts[..batch] {
                mux.written(id, len)
            }
        }
        let size = mux.stats.received.wrapping_add(mux.stats.sent);
        if size != last_size {
            snap.send_replace(mux.sample(transport.key_epoch()));
            last_size = size;
        }
        tokio::select! {
            res=transport.recv()=>{
                let bytes=res?;
                inbound=Instant::now();missed=0;
                if bytes.first().is_some_and(|id|*id>=90){business=inbound}
                mux.input(bytes,inbound.into_std())?;
            },
            command=actions.recv()=>match command{
                Some(Action::Drain(done))=>{let _=done.send(mux.drain());}
                Some(Action::Open(kind,answer))=>mux.open(kind,answer,Instant::now().into_std()),
                Some(Action::Global(g))=>{
                    if mux.draining||mux.globals.len()>=mux.limits.queue_slots {
                        if let Some(tx)=g.reply{let _=tx.send(Err(Error::Limit("pending globals")));}
                    }else{mux.globals.push_back(g)}
                }
                Some(Action::Rekey(done))=>{
                    timeout(mux.limits.request,transport.rekey()).await.map_err(|_|Error::Timeout("rekey"))??;
                    snap.send_replace(mux.sample(transport.key_epoch()));
                    let _=done.send(Ok(()));
                }
                Some(Action::Close(done))=>{
                    let packet=Packet::new(1).number(11).string("closed by application").string("en").finish();
                    timeout(mux.limits.close,transport.send(&packet)).await.map_err(|_|Error::Timeout("disconnect"))??;
                    let _=done.send(Ok(()));
                    return Ok(())
                }
                None=>return Ok(())
            },
            _=wake.notified()=>{},
            _=tick.tick()=>{
                let now=Instant::now();
                if mux.limits.idle.is_some_and(|d|now.duration_since(business)>=d){return Err(Error::Timeout("business idle"))}
                if let Some(d)=mux.limits.keepalive && now.duration_since(inbound)>=d&&now.duration_since(last_ping)>=d{
                    if missed>=mux.limits.missed{return Err(Error::Timeout("keepalive"))}
                    if mux.globals.len()<mux.limits.queue_slots{
                        mux.globals.push_back(Global{name:"keepalive@openssh.com".into(),data:Bytes::new(),reply:None,cleanup:true,want_reply:true});
                    }
                    missed+=1;last_ping=now;
                }
            }
            _=tokio::task::yield_now(),if busy=>{}
        }
    }
}
