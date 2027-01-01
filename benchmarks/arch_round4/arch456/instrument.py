"""Generate an isolated probe, refusing stale or ambiguous anchors."""
from pathlib import Path
import sys,shutil
assert __debug__
root=Path(sys.argv[1]).resolve()
assert root.parent==Path('target').resolve() and root.name.startswith('arch456-')
rt=root/'crates/gateway/runtime/src'
def patch(path,changes):
    s=path.read_text()
    for a,b in changes:
        assert s.count(a)==1, (path,a,s.count(a))
        s=s.replace(a,b)
    path.write_text(s)
shutil.copyfile(Path(__file__).with_name('clock.rs'),rt/'execution_journal/clock.rs')
patch(root/'crates/security/audit/src/state_journal.rs',[
('pub struct StateJournal {','pub struct StateJournal {\n pub diag: Option<[std::time::Instant;3]>,'),
('let mut journal = Self {','let mut journal = Self {\n diag: None,'),
('self.file.write_all(bytes)?;', 'let write = std::time::Instant::now(); self.file.write_all(bytes)?;'),
('let synced = self.file.sync_data();','let synced = self.file.sync_data(); self.diag=Some([write,start,std::time::Instant::now()]);')])
patch(rt/'app.rs',[('crate::security_events::store()\n\t\t\t.drain()\n\t\t\t.map_err(anyhow::Error::msg)?;', '''crate::security_events::store().drain().map_err(anyhow::Error::msg)?;
crate::execution_journal::clock::dump()?;''')])
patch(rt/'execution_journal.rs',[
('mod correlation;', 'pub(crate) mod clock;\nmod correlation;'),
('struct Command {','struct Command {\n slot: usize,'),
('tx.send(Command {','tx.send(Command { slot: usize::MAX,'),
('let log = Ledger::open_version(&config, version)?;', 'let log = Ledger::open_version(&config, version)?; clock::init();'),
('while let Ok(first) = rx.recv() {','''let (mut row,mut batch)=(0u64,0u64);
while let Ok(first) = rx.recv() { batch+=1;'''),
('wait = wait.max(cmd.queued.elapsed());','''let i=cmd.slot;
clock::put(i,6,clock::now());
row+=1;
clock::put(i,0,row);
clock::put(i,1,batch);
clock::put(i,2,match &cmd.job {
    Job::Begin{..}=>1, Job::Start(_)=>2, Job::Finish(..)=>3, Job::Deliver(..)=>4,
    #[cfg(feature="gateway-mcp")] Job::Resolve(..)=>5,
});
wait = wait.max(cmd.queued.elapsed());'''),
('replies.push((cmd.ack, result));','clock::put(i,7,clock::now()); replies.push((cmd.ack,result,i));'),
('if let Err(error) = log.journal.append_group(rows) {','''log.journal.diag=None;
let append=clock::now();
if let Err(error) = log.journal.append_group(rows) {'''),
('tracing::debug!(target:"execution_journal",write_us=start.elapsed','''let done=clock::now();
let times=log.journal.diag.map(|t| t.map(clock::ns)).unwrap_or_default();
tracing::debug!(target:"execution_journal",write_us=start.elapsed'''),
('for (ack, r) in replies {','''for (ack,r,i) in replies {
clock::put(i,8,append);
clock::put(i,9,times[0]);
clock::put(i,10,times[1]);
clock::put(i,11,times[2]);
clock::put(i,12,done);
clock::put(i,13,clock::now());'''),
('security_integration_runtime::with_blocking_io(|| {','''let i=clock::slot();
clock::put(i,3,clock::now());
let outcome=security_integration_runtime::with_blocking_io(|| {'''),
('let cmd = Command {','let cmd = Command { slot:i,'),
('if matches!(cmd.job, Job::Begin', 'clock::put(i,4,clock::now()); if matches!(cmd.job, Job::Begin'),
('rx.recv().map_err(|_| failed())?\n\t})','''clock::put(i,5,clock::now());
let got=rx.recv().map_err(|_| failed())?;
clock::put(i,14,clock::now());
got
});
clock::put(i,15,clock::now());
outcome''')])
