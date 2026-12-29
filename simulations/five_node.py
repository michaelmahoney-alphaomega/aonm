"""Five-node deterministic voter-quorum ZoneManager simulation.

Run from the network-monitor project root:
    python -m simulations.five_node

Requires LocalStore, ZoneManager and MockTransportManager. The simulation tests
the voter-quorum protocol but is not a production consensus implementation.
"""
from __future__ import annotations
import json
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from network_monitor.models import NodeIdentity, MemberInfo, ZoneMembership, ZoneRole
from network_monitor.storage.local_store import LocalStore
from network_monitor.cluster.zone_manager import ZoneManager, ElectionSettings
from network_monitor.network.mock_transport import MockNetwork, MockTransportManager

class FakeClock:
    def __init__(self): self.now=0.0
    def monotonic(self)->float: return self.now
    def advance(self,seconds:float)->None:
        if seconds<0: raise ValueError('Cannot reverse simulation time')
        self.now+=seconds

@dataclass
class SimNode:
    node_id:str
    store:LocalStore
    transport:MockTransportManager
    manager:ZoneManager

class FiveNodeSimulator:
    def __init__(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='zone-election-')
        self.clock=FakeClock()
        self.network=MockNetwork(max_pending=10000)
        self.membership=ZoneMembership('denver',1,(
            MemberInfo('A','127.0.0.1',8501,True,True,100),
            MemberInfo('B','127.0.0.1',8502,True,True,80),
            MemberInfo('C','127.0.0.1',8503,True,False,0),
            MemberInfo('D','127.0.0.1',8504,False,False,0),
            MemberInfo('E','127.0.0.1',8505,False,False,0)))
        self.nodes:dict[str,SimNode]={}
        self.events:list[dict]=[]
        self.settings=ElectionSettings(heartbeat_interval=0.5,
            election_timeout_min=2.0,election_timeout_max=3.0,
            attempt_timeout=2.0,retry_backoff_min=0.5,
            retry_backoff_max=1.0,degraded_after_attempts=3,
            leader_lease_duration=1.5,clock_skew_margin=0.2)
        for member in self.membership.members: self._create(member.node_id)
        for node in self.nodes.values(): node.manager.start()
        self.network.drain()

    def _create(self,node_id:str)->None:
        identity=NodeIdentity(node_id,'denver')
        store=LocalStore(str(Path(self.tmp.name)/f'{node_id}.sqlite3'))
        store.open()
        transport=MockTransportManager(identity,self.network)
        transport.start()
        # Deterministic jitter staggers candidates: A first, B later.
        def jitter(low:float,high:float)->float:
            return low if node_id=='A' else high
        manager=ZoneManager(identity,self.membership,transport,store,
            settings=self.settings,clock=self.clock.monotonic,
            wall_clock=self.clock.monotonic,random_uniform=jitter,
            on_role_changed=lambda old,new,n=node_id:self.events.append(
                {'time':round(self.clock.now,2),'node':n,'from':old.name,'to':new.name}))
        self.nodes[node_id]=SimNode(node_id,store,transport,manager)

    def step(self,seconds:float=0.1)->None:
        self.clock.advance(seconds)
        # Deterministic ordering, one simulated scheduler cycle per step.
        for node_id in sorted(self.nodes): self.nodes[node_id].manager.tick()
        self.network.drain()
        controllers = self.active_controllers()
        if len(controllers) > 1:
            raise AssertionError(f'Multiple zone controllers active: {controllers}')

    def run_for(self,seconds:float,step:float=0.1)->None:
        count=int(round(seconds/step))
        for _ in range(count): self.step(step)

    def active_controllers(self)->list[str]:
        return [n for n,s in self.nodes.items() if s.manager.get_role()==ZoneRole.CONTROLLER]

    def snapshot(self,label:str)->dict:
        data={'scenario':label,'time':round(self.clock.now,2),
              'controllers':self.active_controllers(),
              'nodes':{n:{'role':s.manager.role.name,'term':s.manager.election.term,
                          'election':s.manager.election.state.name,
                          'failed_attempts':s.manager.election.failed_attempts}
                       for n,s in self.nodes.items()},
              'dropped':sum(not record.delivered for record in self.network.history)}
        self.events.append(data)
        return data

    def stop_node(self,node_id:str)->None:
        n=self.nodes[node_id]
        n.manager.stop();n.transport.stop();n.store.close()

    def restart_node(self,node_id:str)->None:
        # Recreate all services, reopening the same SQLite database.
        self._create(node_id)
        self.nodes[node_id].manager.start()
        self.network.drain()

    def close(self)->None:
        for n in self.nodes.values():
            n.manager.stop();n.transport.stop();n.store.close()
        self.tmp.cleanup()

    def __enter__(self): return self
    def __exit__(self,*args): self.close()


def run_scenarios()->list[dict]:
    results=[]
    with FiveNodeSimulator() as sim:
        sim.run_for(4)
        first=sim.snapshot('initial_election')
        assert first['controllers']==['A'],first
        results.append(first)
        sim.stop_node('A')
        sim.run_for(7)
        second=sim.snapshot('primary_failure')
        assert second['controllers']==['B'],second
        results.append(second)
        sim.restart_node('A')
        sim.run_for(3)
        third=sim.snapshot('recovered_primary_no_failback')
        assert third['controllers']==['B'],third
        assert sim.nodes['A'].manager.role==ZoneRole.MEMBER
        results.append(third)

    with FiveNodeSimulator() as sim:
        sim.network.partition({'A'},{'B','C','D','E'})
        sim.run_for(8)
        isolated=sim.snapshot('minority_partition')
        assert isolated['controllers'] in ([],['B']),isolated
        assert 'A' not in isolated['controllers'],isolated
        results.append(isolated)
        sim.network.heal()
        sim.run_for(7)
        healed=sim.snapshot('partition_healed')
        assert len(healed['controllers'])<=1,healed
        results.append(healed)

    with FiveNodeSimulator() as sim:
        # Prevent both candidates from reaching a majority, causing retries.
        sim.network.partition({'A','B'},{'C','D','E'})
        sim.network.block('A','B');sim.network.block('B','A')
        sim.run_for(9)
        hung=sim.snapshot('hung_election')
        assert not hung['controllers'],hung
        assert sim.nodes['A'].manager.election.failed_attempts>=1,hung
        results.append(hung)
    return results

if __name__=='__main__':
    for result in run_scenarios():
        print(json.dumps(result,sort_keys=True))
    print('All five-node simulation assertions passed.')
