"""Five-node deterministic ZoneManager election simulation.

Run from the network-monitor project root:
    python -m simulations.five_node

Requires v0.2 LocalStore, v0.3 ZoneManager and v0.4 MockTransportManager.
Simulation authority is deliberately NOT a production distributed lock service.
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

class SimulatedLeaseAuthority:
    """Single shared in-memory authority with quorum-aware lease renewal.

    This is an oracle for deterministic tests, not a consensus implementation.
    It can inspect all simulated nodes and their connectivity.
    """
    def __init__(self,clock:FakeClock,network:MockNetwork,voters:set[str],ttl:float=3.0):
        self.clock,self.network,self.voters,self.ttl=clock,network,voters,ttl
        self.quorum=len(voters)//2+1
        self.owner:str|None=None
        self.term=0
        self.expires_at=0.0
        self.sequence=0
        self.token:str|None=None

    def _reachable_voters(self,node_id:str)->int:
        node=self.network.nodes.get(node_id)
        if node is None or not node.is_healthy(): return 0
        count=0
        for voter in self.voters:
            peer=self.network.nodes.get(voter)
            if peer is None or not peer.is_healthy(): continue
            if voter==node_id or ((node_id,voter) not in self.network._blocked
                and (voter,node_id) not in self.network._blocked):
                count+=1
        return count

    def _expired(self)->bool: return self.clock.now>=self.expires_at

    def acquire(self,zone_id:str,node_id:str,term:int)->str|None:
        if self._reachable_voters(node_id)<self.quorum: return None
        if self.owner is not None and not self._expired(): return None
        if term<self.term: return None
        self.sequence+=1
        self.owner,self.term=node_id,term
        self.token=f'sim-{self.sequence}-{node_id}-{term}'
        self.expires_at=self.clock.now+self.ttl
        return self.token

    def renew(self,zone_id:str,node_id:str,term:int,token:str)->bool:
        if not self.verify(node_id,term,token): return False
        if self._reachable_voters(node_id)<self.quorum: return False
        self.expires_at=self.clock.now+self.ttl
        return True

    def release(self,zone_id:str,node_id:str,term:int,token:str)->None:
        if self.owner==node_id and self.term==term and self.token==token:
            self.owner,self.token=None,None
            self.expires_at=0.0

    def verify(self,node_id:str,term:int,token:str)->bool:
        return (self.owner==node_id and self.term==term and self.token==token
                and not self._expired())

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
        self.authority=SimulatedLeaseAuthority(self.clock,self.network,{'A','B','C'})
        self.nodes:dict[str,SimNode]={}
        self.events:list[dict]=[]
        self.settings=ElectionSettings(heartbeat_interval=0.5,
            election_timeout_min=2.0,election_timeout_max=3.0,
            attempt_timeout=2.0,retry_backoff_min=0.5,
            retry_backoff_max=1.0,degraded_after_attempts=3)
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
            settings=self.settings,authority=self.authority,
            clock=self.clock.monotonic,random_uniform=jitter,
            verify_controller=self.authority.verify,
            on_role_changed=lambda old,new,n=node_id:self.events.append(
                {'time':round(self.clock.now,2),'node':n,'from':old.name,'to':new.name}))
        self.nodes[node_id]=SimNode(node_id,store,transport,manager)

    def step(self,seconds:float=0.1)->None:
        self.clock.advance(seconds)
        # Deterministic ordering, one simulated scheduler cycle per step.
        for node_id in sorted(self.nodes): self.nodes[node_id].manager.tick()
        self.network.drain()

    def run_for(self,seconds:float,step:float=0.1)->None:
        count=int(round(seconds/step))
        for _ in range(count): self.step(step)

    def active_controllers(self)->list[str]:
        return [n for n,s in self.nodes.items() if s.manager.get_role()==ZoneRole.CONTROLLER]

    def snapshot(self,label:str)->dict:
        data={'scenario':label,'time':round(self.clock.now,2),
              'controllers':self.active_controllers(),
              'authority_owner':self.authority.owner if not self.authority._expired() else None,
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
