"""Apply probes only to disposable git archive copies. No executable logic replaced."""
from pathlib import Path
import sys
base=Path(sys.argv[1])/'crates'
def inject(name,anchor,extra,after=False):
    p=base/name
    s=p.read_text()
    assert s.count(anchor)==1,(p,anchor,s.count(anchor))
    p.write_text(s.replace(anchor,anchor+extra if after else extra+anchor))
inject('gateway/app/src/lib.rs','pprof_alloc::configure_with_default(DEFAULT_ALLOCATOR)?;', '''
    std::thread::spawn(|| loop {
        eprintln!("R3 heap {}",serde_json::to_string(&pprof_alloc::allocator::snapshot_for(pprof_alloc::allocator::AllocatorKind::Jemalloc)).unwrap());
        std::thread::sleep(std::time::Duration::from_secs(2));
    });
''',True)
def sample(label,vec,every):
    return '''
    {
        static N: std::sync::atomic::AtomicUsize=std::sync::atomic::AtomicUsize::new(0);
        if N.fetch_add(1,std::sync::atomic::Ordering::Relaxed) % '''+str(every)+''' == 0 {
            eprintln!("R3 '''+label+''' {} {}",'''+vec+'''.len(),'''+vec+'''.capacity());
        }
    }
'''
inject('gateway/runtime/src/proxy/routing_security.rs','Ok((guards, target))',sample('guards','guards',32768))
inject('security/pipeline/src/lib.rs','fn sweep(&mut self, now: DateTime<Utc>) {',sample('broker','self.entries',256),True)
inject('gateway/runtime/src/security_events/group_commit.rs','let mut offset = 0;',sample('events','events',10)+sample('acks','acks',10))
def admission():
    p=base/'security/integration-runtime/src/remote_worker.rs'
    s=p.read_text()
    for label in ('slots_full','wait_expired','closed'):
        s=s.replace('map_err(|_| error)?','map_err(|_| {eprintln!("R3 '+label+'");error})?',1)
    p.write_text(s)
admission()
