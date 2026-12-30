"""Verify actual Linux worker limits and containment without archive downloads."""
from pathlib import Path
import argparse,json,os,subprocess,time

ROOT=Path(__file__).resolve().parents[1]
ID='a'*32

def inspect(worker,args,expected):
    def filters(status):
        return int(next(line.split(':',1)[1]for line in status.splitlines()if line.startswith('Seccomp_filters:')))
    inherited_filters=filters(Path('/proc/self/status').read_text())
    process=subprocess.Popen([str(worker),*args],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
        env={**os.environ,'CRX_STATIC_CPU_SECONDS':'999999'})
    try:
        for _ in range(500):
            assert process.poll() is None,'Worker exited before limits were inspected'
            status=(Path('/proc')/str(process.pid)/'status').read_text()
            values=(Path('/proc')/str(process.pid)/'limits').read_text().splitlines()
            def limit(name):
                line=next(line for line in values if line.startswith(name))
                return line[len(name):].split()[:2]
            # A container may already set NoNewPrivs and a seccomp filter. Wait
            # for the worker's additional filter, installed after all limits,
            # instead of inspecting the middle of its startup sequence.
            if ('NoNewPrivs:\t1' in status and 'Seccomp:\t2' in status and
                filters(status)>inherited_filters and
                limit('Max cpu time')==[str(expected),str(expected+1)] and
                limit('Max address space')==[str(768*1024*1024)]*2 and
                limit('Max core file size')==['0','0']):break
            time.sleep(.01)
        else:raise AssertionError('Worker did not install containment')
        values=(Path('/proc')/str(process.pid)/'limits').read_text().splitlines()
        def limit(name):
            line=next(line for line in values if line.startswith(name))
            return line[len(name):].split()[:2]
        assert limit('Max cpu time')==[str(expected),str(expected+1)],values
        assert limit('Max address space')==[str(768*1024*1024)]*2,values
        assert limit('Max core file size')==['0','0'],values
        assert 'Seccomp:\t2' in status,status
        output,_=process.communicate(b'',timeout=3)
        assert process.returncode==0 and json.loads(output)['ok'] is False
    finally:
        if process.poll()is None:process.kill();process.wait()

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--worker',type=Path,default=ROOT/'target/release/crx-static-worker')
    args=parser.parse_args();worker=args.worker.resolve(strict=True)
    inspect(worker,[ID],90)
    inspect(worker,['--bounded-static',ID],19)
    inspect(worker,['--source',ID,'list','0'],19)
    result=subprocess.run([str(worker),'--self-test-no-network'],capture_output=True,text=True,check=True,timeout=5)
    checks=json.loads(result.stdout)
    assert all(checks[name]for name in ['tcp_blocked','udp_blocked','local_socket_blocked','file_read_blocked','file_create_blocked','child_process_blocked'])
    rejected=subprocess.run([str(worker),'--cpu-seconds','999999',ID],capture_output=True,timeout=3)
    assert rejected.returncode==2,'Command-line input selected an unbounded CPU budget'
    print(json.dumps({'passed':True,'full_archive_cpu_seconds':90,'full_archive_hard_cpu_seconds':91,
        'source_and_bounded_cpu_seconds':19,'memory_limit_unchanged':True,'core_dumps_disabled':True,
        'environment_cannot_override_limits':True,'arbitrary_budget_argument_refused':True,
        'containment_checks':checks}))

if __name__=='__main__':main()
