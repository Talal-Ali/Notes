from os_ken.controller import event


class EventFlowSnapshot(event.EventBase):
    def __init__(self, dpid, ts, dt, flows):
        super().__init__()
        self.dpid = dpid
        self.ts = ts
        self.dt = dt
        self.flows = flows
